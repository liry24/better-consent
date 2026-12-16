import { integer, sqliteTable, text } from 'drizzle-orm/sqlite-core'

const timestamp = (name: string) => integer(name, { mode: 'timestamp_ms' })

export const user = sqliteTable('user', {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    email: text('email').notNull().unique(),
    emailVerified: integer('emailVerified', { mode: 'boolean' }).notNull(),
    image: text('image'),
    createdAt: timestamp('createdAt').notNull(),
    updatedAt: timestamp('updatedAt').notNull(),
})

export const session = sqliteTable('session', {
    id: text('id').primaryKey(),
    expiresAt: timestamp('expiresAt').notNull(),
    token: text('token').notNull().unique(),
    createdAt: timestamp('createdAt').notNull(),
    updatedAt: timestamp('updatedAt').notNull(),
    ipAddress: text('ipAddress'),
    userAgent: text('userAgent'),
    userId: text('userId').notNull(),
})

export const account = sqliteTable('account', {
    id: text('id').primaryKey(),
    accountId: text('accountId').notNull(),
    providerId: text('providerId').notNull(),
    userId: text('userId').notNull(),
    accessToken: text('accessToken'),
    refreshToken: text('refreshToken'),
    idToken: text('idToken'),
    accessTokenExpiresAt: timestamp('accessTokenExpiresAt'),
    refreshTokenExpiresAt: timestamp('refreshTokenExpiresAt'),
    scope: text('scope'),
    password: text('password'),
    createdAt: timestamp('createdAt').notNull(),
    updatedAt: timestamp('updatedAt').notNull(),
})

export const verification = sqliteTable('verification', {
    id: text('id').primaryKey(),
    identifier: text('identifier').notNull(),
    value: text('value').notNull(),
    expiresAt: timestamp('expiresAt').notNull(),
    createdAt: timestamp('createdAt').notNull(),
    updatedAt: timestamp('updatedAt').notNull(),
})

export const consent = sqliteTable('consent', {
    id: text('id').primaryKey(),
    userId: text('userId').notNull(),
    document: text('document').notNull(),
    version: text('version').notNull(),
    action: text('action').notNull(),
    variant: text('variant'),
    revision: text('revision'),
    createdAt: timestamp('createdAt').notNull(),
    source: text('source').notNull(),
    evidence: text('evidence', { mode: 'json' }).notNull(),
    labels: text('labels', { mode: 'json' }).notNull(),
    recordedDate: timestamp('recordedDate').notNull(),
})

export const consentRelease = sqliteTable('consentRelease', {
    id: text('id').primaryKey(),
    document: text('document').notNull(),
    version: text('version').notNull(),
    revision: text('revision'),
    revisions: text('revisions', { mode: 'json' }),
    effectiveAt: timestamp('effectiveAt').notNull(),
    enforceAt: timestamp('enforceAt'),
    createdAt: timestamp('createdAt').notNull(),
})
