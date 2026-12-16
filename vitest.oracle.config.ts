import { defineConfig } from 'vitest/config'

// Oracle files run only through this config (`vp run test:oracles`, `vp run oracles:gaps`), apart from `vp test`.
export default defineConfig({
    test: {
        environment: 'node',
        include: ['test/oracles/**/*.oracle.test.ts'],
        typecheck: { enabled: false },
        fileParallelism: false,
        maxWorkers: 1,
        hookTimeout: 120_000,
        testTimeout: 120_000,
    },
})
