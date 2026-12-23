/**
 * Measures work by the CPU time of this thread, for tests that bound how much
 * work something is. The time on the clock also holds the time the machine
 * gave to others: several times as much when it is busy.
 */
export const measureCpu = <A>(work: () => A): { readonly result: A; readonly cpuMs: number } => {
  const before = process.threadCpuUsage()
  const result = work()
  const { user, system } = process.threadCpuUsage(before)
  return { result, cpuMs: (user + system) / 1000 }
}
