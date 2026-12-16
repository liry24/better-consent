import { DatabaseSync } from 'node:sqlite'

import { describe, expect, it } from 'vitest'

import { verifyConsentTransport } from '../fixtures/transport'

describe('HTTP transport date restoration', () => {
    it('restores Date instances via x-better-consent-dates while preserving ISO strings inside JSON', async () => {
        const database = new DatabaseSync(':memory:')
        try {
            await verifyConsentTransport(database)
        } finally {
            if (database.isOpen) database.close()
        }
        expect(database.isOpen).toBe(false)
    })
})
