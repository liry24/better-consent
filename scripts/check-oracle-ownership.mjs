import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'

const repoRoot = resolve(import.meta.dirname, '..')
const srcDir = join(repoRoot, 'packages/better-consent/src')
const oraclesDir = join(repoRoot, 'test/oracles')
const gapsWorkflowPath = join(repoRoot, '.github/workflows/oracles-gaps.yml')

const typesPath = join(srcDir, 'types.ts')
const typesSource = readFileSync(typesPath, 'utf8')
if (/^export\s+(?:async\s+)?(?:function|const|class|let|var)\b/mu.test(typesSource)) {
    process.stderr.write(
        'packages/better-consent/src/types.ts contains runtime exports; include it in oracle ownership.\n',
    )
    process.exit(1)
}

const runtimeSources = readdirSync(srcDir)
    .filter((name) => name.endsWith('.ts') && name !== 'types.ts')
    .map((name) => `packages/better-consent/src/${name}`)
    .toSorted()

const ownedByOracles = new Set()
for (const file of readdirSync(oraclesDir)) {
    if (!file.endsWith('.oracle.test.ts')) continue
    const content = readFileSync(join(oraclesDir, file), 'utf8')
    for (const match of content.matchAll(/owns:\s*\[([^\]]*)\]/gsu)) {
        for (const item of match[1].matchAll(/['"]([^'"]+)['"]/gu)) {
            ownedByOracles.add(item[1])
        }
    }
}

const workflowText = readFileSync(gapsWorkflowPath, 'utf8')
const ownedBlock = /OWNED_SOURCES:\s*\|\s*\r?\n((?:[ \t]+\S.*\r?\n?)*)/u.exec(workflowText)
if (!ownedBlock) {
    process.stderr.write(`Could not parse OWNED_SOURCES block in ${relative(repoRoot, gapsWorkflowPath)}\n`)
    process.exit(1)
}
const ownedInWorkflow = new Set(
    ownedBlock[1]
        .split(/\r?\n/u)
        .map((line) => line.trim())
        .filter(Boolean),
)

const runtimeSet = new Set(runtimeSources)
const errors = []

for (const src of runtimeSources) {
    if (!ownedByOracles.has(src)) errors.push(`Unowned in test/oracles: ${src}`)
    if (!ownedInWorkflow.has(src)) errors.push(`Missing from .github/workflows/oracles-gaps.yml OWNED_SOURCES: ${src}`)
}

for (const src of ownedByOracles) {
    if (!runtimeSet.has(src) && !existsSync(join(repoRoot, src))) {
        errors.push(`Stale owns entry in test/oracles: ${src}`)
    } else if (!runtimeSet.has(src)) {
        errors.push(`Unexpected non-runtime owns entry in test/oracles: ${src}`)
    }
}

for (const src of ownedInWorkflow) {
    if (!runtimeSet.has(src)) {
        errors.push(`Stale OWNED_SOURCES entry in .github/workflows/oracles-gaps.yml: ${src}`)
    }
}

if (errors.length > 0) {
    for (const err of errors) process.stderr.write(`oracle-ownership: ${err}\n`)
    process.exit(1)
}

process.stdout.write(
    `oracle-ownership: all ${runtimeSources.length} runtime source files owned by oracles and workflow.\n`,
)
