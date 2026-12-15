// @local/dsh-exec-privilege/fs
//
// Non-destructive `ctx.fs` router. It does NOT replace the shipped
// `SandboxedFileSystem` provider and does NOT disable `fs-sandbox`: replacing a
// core provider makes the Host tear the whole filesystem service down during
// installation, which also drops every Session that depends on it. Instead the
// live service is decorated in place, so the service instance, its dependents,
// and the open Sessions stay exactly where they are.
//
// The shipped policy fence still runs in the Host. When the current Session has
// selected a worker level, only the actual file operation is forwarded to that
// worker; the sandbox decision remains the Host's.
import { findRuntimeDir, loadPackage } from './runtime.js'

const runtimeDir = findRuntimeDir()
if (!runtimeDir) throw new Error('exec-privilege/fs: cannot locate the DSH runtime directory')
const { FsError } = loadPackage(runtimeDir, '@deepseek-ai/dsh-fs')

function asFsError(error) {
  if (error instanceof FsError) return error
  if (error && typeof error === 'object' && typeof error.code === 'string' && error.code.startsWith('FS_')) {
    return new FsError(error.message ?? String(error), error.code, { cause: error })
  }
  return new FsError(error instanceof Error ? error.message : String(error), 'FS_IO_ERROR', { cause: error })
}

function throwIfAborted(signal, verb) {
  if (signal?.aborted) throw new FsError(`${verb} aborted`, 'FS_ABORTED')
}

/**
 * Decorate one live filesystem service with worker routing.
 *
 * Every wrapper picks the level for the calling Session (from the per-call
 * sandbox policy when it carries a session, otherwise from the initiating
 * Agent) and calls the original method when that level is the Host's own.
 * No method is added to the Cordis registry, so installing or unloading this
 * plugin never disposes `ctx.fs` or its dependents.
 *
 * @param fsService - the live `ctx.fs` service.
 * @param execService - the execution-privilege service.
 * @returns a disposer that restores every original method.
 */
export function installFileRouting(fsService, execService) {
  if (fsService === undefined || fsService === null) throw new Error('exec-privilege/fs: ctx.fs is unavailable')
  const originals = new Map()
  const sessionFor = (policy) => policy?.sessionId ?? execService.currentSessionId()
  const levelFor = (policy) => execService.levelFor(sessionFor(policy))
  const call = async (op, payload) => {
    try {
      return await execService.fsRequest(levelFor(payload?.sandboxPolicy), op, payload)
    } catch (error) {
      throw asFsError(error)
    }
  }
  const define = (name, replacement) => {
    originals.set(name, fsService[name])
    Object.defineProperty(fsService, name, {
      value: replacement,
      configurable: true,
      writable: true,
      enumerable: false,
    })
  }

  define('resolve', async function resolve(path, opts) {
    throwIfAborted(opts?.signal, 'resolve')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('resolve').call(this, path, opts)
    const result = await call('fs.resolve', { path, cwd: opts?.cwd ?? this.config?.cwd, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(opts?.signal, 'resolve')
    return result
  })

  define('stat', async function stat(target, signal) {
    throwIfAborted(signal, 'stat')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('stat').call(this, target, signal)
    const result = await call('fs.stat', { target, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'stat')
    return result
  })

  define('lstat', async function lstat(path, opts, signal) {
    throwIfAborted(signal, 'lstat')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('lstat').call(this, path, opts, signal)
    const result = await call('fs.lstat', { path, cwd: opts?.cwd ?? this.config?.cwd, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'lstat')
    return result
  })

  define('readText', async function readText(target, signal) {
    throwIfAborted(signal, 'read')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('readText').call(this, target, signal)
    const result = await call('fs.readText', { target, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'read')
    return result
  })

  define('streamText', function streamText(target, signal) {
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('streamText').call(this, target, signal)
    if (signal?.aborted) return Promise.reject(new FsError('read aborted', 'FS_ABORTED'))
    const source = execService.fsStreamText(level, target)
    return (async function* stream() {
      for await (const chunk of await source) {
        if (signal?.aborted) throw new FsError('read aborted', 'FS_ABORTED')
        yield typeof chunk === 'string' ? chunk : chunk?.text ?? ''
      }
    })()
  })

  define('readBytes', async function readBytes(target, signal, maxBytes) {
    throwIfAborted(signal, 'read')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('readBytes').call(this, target, signal, maxBytes)
    const result = await call('fs.readBytes', { target, maxBytes, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'read')
    return Buffer.from(result.data, 'base64')
  })

  define('readByteRange', async function readByteRange(target, range, signal) {
    throwIfAborted(signal, 'read')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('readByteRange').call(this, target, range, signal)
    const result = await call('fs.readByteRange', { target, range, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'read')
    return Buffer.from(result.data, 'base64')
  })

  define('listDir', async function listDir(target, signal) {
    throwIfAborted(signal, 'list')
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('listDir').call(this, target, signal)
    const result = await call('fs.listDir', { target, sandboxPolicy: { sessionId: execService.currentSessionId() } })
    throwIfAborted(signal, 'list')
    return result
  })

  define('writeText', async function writeText(target, content, expected, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('writeText').call(this, target, content, expected, signal, sandboxPolicy)
    const checked = await fsService.checkedTarget(target, sandboxPolicy)
    throwIfAborted(signal, 'write')
    const result = await call('fs.writeText', { target: checked, content, expected, sandboxPolicy })
    throwIfAborted(signal, 'write')
    return result
  })

  define('writeBytes', async function writeBytes(target, data, expected, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('writeBytes').call(this, target, data, expected, signal, sandboxPolicy)
    const checked = await fsService.checkedTarget(target, sandboxPolicy)
    throwIfAborted(signal, 'write')
    const result = await call('fs.writeBytes', {
      target: checked,
      data: Buffer.from(data).toString('base64'),
      expected,
      sandboxPolicy,
    })
    throwIfAborted(signal, 'write')
    return result
  })

  define('editText', async function editText(target, edit, expected, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('editText').call(this, target, edit, expected, signal, sandboxPolicy)
    const checked = await fsService.checkedTarget(target, sandboxPolicy)
    throwIfAborted(signal, 'edit')
    const result = await call('fs.editText', { target: checked, edit, expected, sandboxPolicy })
    throwIfAborted(signal, 'edit')
    return result
  })

  define('patchText', async function patchText(target, hunks, expected, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('patchText').call(this, target, hunks, expected, signal, sandboxPolicy)
    const checked = await fsService.checkedTarget(target, sandboxPolicy)
    throwIfAborted(signal, 'patch')
    const result = await call('fs.patchText', { target: checked, hunks, expected, sandboxPolicy })
    throwIfAborted(signal, 'patch')
    return result
  })

  define('deleteFile', async function deleteFile(target, expected, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('deleteFile').call(this, target, expected, signal, sandboxPolicy)
    const checked = await fsService.checkedTarget(target, sandboxPolicy)
    throwIfAborted(signal, 'delete')
    const result = await call('fs.deleteFile', { target: checked, expected, sandboxPolicy })
    throwIfAborted(signal, 'delete')
    return result
  })

  define('moveFile', async function moveFile(source, destination, options, signal, sandboxPolicy) {
    const level = levelFor(sandboxPolicy)
    if (level === execService.hostLevel) return originals.get('moveFile').call(this, source, destination, options, signal, sandboxPolicy)
    const checkedSource = await fsService.checkedTarget(source, sandboxPolicy)
    const checkedDestination = await fsService.checkedTarget(destination, sandboxPolicy)
    throwIfAborted(signal, 'move')
    const result = await call('fs.moveFile', {
      source: checkedSource,
      destination: checkedDestination,
      options,
      sandboxPolicy,
    })
    throwIfAborted(signal, 'move')
    return result
  })

  define('watch', async function watch(target, changed, signal) {
    const level = levelFor(undefined)
    if (level === execService.hostLevel) return originals.get('watch').call(this, target, changed, signal)
    throwIfAborted(signal, 'watch')
    return execService.fsWatch(level, target, changed)
  })

  return () => {
    for (const [name, original] of originals) {
      try {
        Object.defineProperty(fsService, name, {
          value: original,
          configurable: true,
          writable: true,
          enumerable: false,
        })
      } catch {}
    }
    originals.clear()
  }
}
