type Sftp = { host: string; port: string; hostKey: string }

/**
 * SFTP form after a change: a confirmed server key belongs to one address.
 * Another host or port drops it (the new server is tested and confirmed), the
 * saved address brings the saved key back.
 */
export function followHost<T extends Sftp>(next: T, prev: T, saved: T): T {
  if (next.host === prev.host && next.port === prev.port) return next
  return { ...next, hostKey: next.host === saved.host && next.port === saved.port ? saved.hostKey : "" }
}
