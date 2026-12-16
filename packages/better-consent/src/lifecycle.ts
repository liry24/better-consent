import type { InternalLogger } from '@better-auth/core/env'
import { APIError } from 'better-auth/api'

import type { ConsentAction, ConsentAfterHook, ConsentHookErrorEvent, ConsentHookResult, ConsentOptions } from './types'

export function isolated<T extends { headers: Headers }>(event: T): T {
    const data: Record<string, unknown> = {}
    let hasContext = false
    let context: unknown
    for (const [key, value] of Object.entries(event)) {
        if (key === 'headers') continue
        if (key === 'context') {
            hasContext = true
            context = value
            continue
        }
        data[key] = value
    }
    const copied = structuredClone(data)
    if (hasContext) {
        try {
            copied.context = structuredClone(context)
        } catch {
            // Preserve non-cloneable request-scoped context objects (e.g. client proxies or functions) by reference.
            copied.context = context
        }
    }
    return Object.assign({ ...event }, copied, { headers: new Headers(event.headers) })
}

export async function reportHookError(
    logger: InternalLogger,
    onHookError: ConsentOptions['onHookError'],
    event: ConsentHookErrorEvent,
): Promise<void> {
    if (!onHookError) return
    try {
        await onHookError(event)
    } catch (handlerError) {
        logger.error('Consent hook error callback failed', {
            operation: event.operation,
            hook: event.hook,
            error: handlerError instanceof Error ? handlerError.message : 'Unknown error',
        })
    }
}

export async function runBeforeHook<E extends { headers: Headers }>(
    hook: ((event: E) => void | Promise<void>) | undefined,
    event: E,
): Promise<void> {
    if (!hook) return
    try {
        const result: unknown = await hook(isolated(event))
        if (typeof result === 'boolean') throw new Error('Consent before hooks must not return a boolean')
    } catch (error) {
        if (error instanceof APIError) throw error
        throw new APIError('INTERNAL_SERVER_ERROR', {
            code: 'CONSENT_HOOK_FAILED',
            message: 'Consent before hook failed',
        })
    }
}

export async function runAfterHook<E extends { headers: Headers }>(
    logger: InternalLogger,
    hook: ((event: E) => void | Promise<void>) | undefined,
    event: E,
    operation: ConsentAction | 'transfer',
    userId: string,
    hookName: ConsentAfterHook,
    onHookError?: ConsentOptions['onHookError'],
): Promise<ConsentHookResult> {
    if (!hook) return { status: 'skipped', failed: [] }
    try {
        const result: unknown = await hook(isolated(event))
        if (typeof result === 'boolean') throw new Error('Consent after hooks must not return a boolean')
        return { status: 'completed', failed: [] }
    } catch (error) {
        logger.error('Consent after hook failed; committed consent records are not rolled back', {
            operation,
            hook: hookName,
            error: error instanceof Error ? error.message : 'Unknown error',
        })
        await reportHookError(logger, onHookError, {
            operation,
            userId,
            hook: hookName,
            error,
        })
        return { status: 'failed', failed: [hookName] }
    }
}
