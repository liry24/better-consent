import { defineConfig } from 'vite-plus'

export default defineConfig({
    fmt: {
        printWidth: 120,
        semi: false,
        singleQuote: true,
        tabWidth: 4,
        trailingComma: 'all',
        sortImports: true,
        sortPackageJson: true,
        ignorePatterns: [
            '**/*.md',
            '**/dist/**',
            '**/node_modules/**',
            '**/.contract-*/**',
            '**/.oracle-gaps-*/**',
            'test/generated/**',
        ],
    },
    lint: {
        categories: { correctness: 'error', perf: 'warn', suspicious: 'error' },
        env: { browser: true, node: true },
        ignorePatterns: [
            '**/dist/**',
            '**/node_modules/**',
            '**/.contract-*/**',
            '**/.oracle-gaps-*/**',
            'test/generated/**',
        ],
        options: { typeAware: true, typeCheck: true },
        plugins: ['import', 'typescript', 'unicorn', 'vitest'],
        rules: {
            'import/no-cycle': 'error',
            'no-console': 'warn',
            'typescript/no-explicit-any': 'error',
            'typescript/no-floating-promises': 'error',
        },
        overrides: [
            {
                files: ['test/**/*.ts'],
                rules: {
                    'typescript/no-explicit-any': 'error',
                    'typescript/no-meaningless-void-operator': 'off',
                    'typescript/no-unsafe-type-assertion': 'off',
                    'no-await-in-loop': 'off',
                },
            },
            {
                // Stand-in for @tanstack/eslint-plugin-oracles in this Oxlint + TypeScript 7 toolchain:
                // oracle files register tests only through oracleProperty() without raw fast-check or disabled/focused tests.
                files: ['test/oracles/**/*.ts'],
                rules: {
                    'vitest/no-disabled-tests': 'error',
                    'vitest/no-focused-tests': 'error',
                    'no-restricted-imports': [
                        'error',
                        {
                            paths: [
                                {
                                    name: 'vitest',
                                    importNames: ['bench', 'describe', 'it', 'suite', 'test'],
                                    message: 'Oracle files register tests only through oracleProperty().',
                                },
                                {
                                    name: '@fast-check/vitest',
                                    message: 'Oracle files register tests only through oracleProperty().',
                                },
                                {
                                    name: 'fast-check',
                                    importNames: ['assert', 'check', 'pre'],
                                    message: 'Oracle files run campaigns only through oracleProperty().',
                                },
                            ],
                        },
                    ],
                    'no-restricted-properties': [
                        'error',
                        {
                            object: 'fc',
                            property: 'assert',
                            message: 'Oracle files run campaigns only through oracleProperty().',
                        },
                        {
                            object: 'fc',
                            property: 'check',
                            message: 'Oracle files run campaigns only through oracleProperty().',
                        },
                        {
                            object: 'fc',
                            property: 'pre',
                            message: 'Put legality in the history grammar or resolve(), not fc.pre().',
                        },
                    ],
                },
            },
        ],
    },
    tsconfig: 'test/tsconfig.json',
    test: {
        fileParallelism: false,
        maxWorkers: 1,
        projects: ['unit', 'integration', 'consumer'].map((name) => ({
            test: {
                name,
                include: [`test/${name}/**/*.test.ts`],
                environment: 'node',
                fileParallelism: false,
                hookTimeout: 300_000,
                testTimeout: 300_000,
            },
        })),
    },
})
