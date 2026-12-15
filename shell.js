// @local/dsh-exec-privilege/shell
//
// Non-destructive `ctx.shell` router. It decorates the live
// `SandboxPwshExecutor` instead of replacing the shipped `pwsh-sandbox` row,
// because unloading that core provider during installation also tears down the
// Agents and Sessions that depend on it.
//
// The shipped executor still resolves the command, builds the confined argv,
// applies the sandbox policy, and classifies denials. Only the final spawn is
// forwarded to the privilege worker when the calling Session selected a worker
// level.
import { findRuntimeDir } from './runtime.js'

const runtimeDir = findRuntimeDir()
if (!runtimeDir) throw new Error('exec-privilege/shell: cannot locate the DSH runtime directory')

/**
 * Decorate one live shell service with worker routing.
 *
 * `PwshLocalExecutor.executeArgv` reads `this.ctx.subprocess` for the spawn and
 * a few instance fields for its lifecycle. The facade below keeps the live
 * executor as the prototype so every other method and field stays intact, and
 * overrides only the subprocess seam for this one call.
 *
 * @param shellService - the live `ctx.shell` service.
 * @param execService - the execution-privilege service.
 * @param realSubprocess - the Host's `ctx.subprocess` service.
 * @returns a disposer that restores the original method.
 */
export function installShellRouting(shellService, execService, realSubprocess) {
  if (shellService === undefined || shellService === null) throw new Error('exec-privilege/shell: ctx.shell is unavailable')
  const original = shellService.executeArgv
  if (typeof original !== 'function') throw new Error('exec-privilege/shell: executeArgv is unavailable')
  if (realSubprocess === undefined) throw new Error('exec-privilege/shell: ctx.subprocess is unavailable')

  const routed = function executeArgv(spec, argvOrPrepare, onStarted) {
    const sessionId = spec?.sandboxPolicy?.sessionId ?? execService.currentSessionId()
    const level = execService.levelFor(sessionId)
    if (level === execService.hostLevel) return original.call(this, spec, argvOrPrepare, onStarted)

    const facade = Object.create(this, {
      ctx: {
        value: {
          subprocess: {
            spawn: (request) => execService.spawnShell(request, realSubprocess, level),
          },
        },
        writable: true,
        configurable: true,
        enumerable: true,
      },
      config: { value: this.config, writable: true, configurable: true, enumerable: true },
      processFacts: { value: this.processFacts, writable: true, configurable: true, enumerable: true },
      declaredPwshPath: { value: this.declaredPwshPath, writable: true, configurable: true, enumerable: true },
      resolvedPwshPath: { value: this.resolvedPwshPath, writable: true, configurable: true, enumerable: true },
    })
    return original.call(facade, spec, argvOrPrepare, onStarted)
  }

  Object.defineProperty(shellService, 'executeArgv', {
    value: routed,
    configurable: true,
    writable: true,
    enumerable: false,
  })

  return () => {
    try {
      Object.defineProperty(shellService, 'executeArgv', {
        value: original,
        configurable: true,
        writable: true,
        enumerable: false,
      })
    } catch {}
  }
}
