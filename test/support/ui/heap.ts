/**
 * What a document's JavaScript memory still holds (I9): a heap snapshot of
 * the frame's own V8 isolate, taken over the DevTools protocol after a forced
 * garbage collection. Everything in it is reachable from somewhere, whoever
 * keeps it: a closure, React, Effect, a timer, the engine itself.
 *
 * Not in it: memory outside V8 (a control's text in the browser's own
 * structures, a request body on its way), which no script can reach through
 * an object.
 */
import type { Frame } from "playwright-core"

interface Snapshot {
  readonly snapshot: {
    readonly meta: {
      readonly node_fields: ReadonlyArray<string>
      readonly node_types: ReadonlyArray<ReadonlyArray<string>>
      readonly edge_fields: ReadonlyArray<string>
      readonly edge_types: ReadonlyArray<ReadonlyArray<string>>
    }
  }
  readonly nodes: ReadonlyArray<number>
  readonly edges: ReadonlyArray<number>
  readonly strings: ReadonlyArray<string>
}

const takeSnapshot = async (frame: Frame): Promise<Snapshot> => {
  const context = frame.page().context()
  // A frame of another site than its page has a session of its own (`isolateSites`, `browser.ts`).
  const session = await context.newCDPSession(
    frame === frame.page().mainFrame() ? frame.page() : frame,
  )
  try {
    await session.send("HeapProfiler.enable")
    await session.send("HeapProfiler.collectGarbage")
    const chunks: Array<string> = []
    session.on("HeapProfiler.addHeapSnapshotChunk", ({ chunk }) => chunks.push(chunk))
    await session.send("HeapProfiler.takeHeapSnapshot", { reportProgress: false })
    return JSON.parse(chunks.join("")) as Snapshot
  } finally {
    await session.detach()
  }
}

/** The steps from the outermost object to `target`, following no weak reference. */
const describePath = (heap: Snapshot, target: number): string => {
  const { node_fields, node_types, edge_fields, edge_types } = heap.snapshot.meta
  const size = node_fields.length
  const step = edge_fields.length
  const edgeCount = node_fields.indexOf("edge_count")
  const holders = new Map<number, Array<readonly [from: number, edge: number]>>()
  for (let node = 0, edge = 0; node < heap.nodes.length / size; node++) {
    for (let i = 0; i < heap.nodes[node * size + edgeCount]!; i++, edge += step) {
      const type = edge_types[0]![heap.edges[edge]!]!
      if (type === "weak") continue
      // A weak map's entry is held by its key, not by the map's table (whose edge says so too).
      if (
        type === "internal" &&
        node_types[0]![heap.nodes[node * size]!] !== "object" &&
        heap.strings[heap.edges[edge + 1]!]!.includes("part of key ")
      ) {
        continue
      }
      const to = heap.edges[edge + 2]! / size
      const known = holders.get(to)
      if (known === undefined) holders.set(to, [[node, edge]])
      else known.push([node, edge])
    }
  }
  const nameOf = (edge: number) => {
    const type = edge_types[0]![heap.edges[edge]!]!
    const name = heap.edges[edge + 1]!
    if (type === "element" || type === "hidden") return `[${name}]`
    // V8 names a weak map's entry after its key and its value, which may be the text.
    return heap.strings[name]!.replace(/^.*part of key .*$/s, "a WeakMap's value for it")
  }
  const via = new Map<number, readonly [to: number, edge: number]>()
  const queue = [target]
  const seen = new Set(queue)
  for (let node = queue.shift(); node !== undefined && node !== 0; node = queue.shift()) {
    for (const [from, edge] of holders.get(node) ?? []) {
      if (seen.has(from)) continue
      seen.add(from)
      via.set(from, [node, edge])
      queue.push(from)
    }
  }
  const names: Array<string> = []
  for (let at = via.get(0); at !== undefined; at = via.get(at[0])) names.push(nameOf(at[1]))
  return names.slice(-10).join(" > ")
}

/**
 * The strings in `heap` that hold one of `needles`, each as its node and the
 * needles in it. A string is recorded with its first 1024 characters, so keep
 * what is looked for near the front of a value.
 */
const stringsWith = (heap: Snapshot, needles: ReadonlyArray<string>) => {
  const { node_fields, node_types } = heap.snapshot.meta
  const size = node_fields.length
  const [type, name] = [node_fields.indexOf("type"), node_fields.indexOf("name")]
  const found: Array<{ readonly node: number; readonly held: ReadonlyArray<number> }> = []
  for (let node = 0; node < heap.nodes.length / size; node++) {
    if (!node_types[0]![heap.nodes[node * size + type]!]!.includes("string")) continue
    const text = heap.strings[heap.nodes[node * size + name]!]!
    const held = needles.flatMap((needle, i) => (text.includes(needle) ? [i] : []))
    if (held.length > 0) found.push({ node, held })
  }
  return found
}

/** Which of `needles` the frame's heap holds, by their index. */
export const heldInHeap = async (
  frame: Frame,
  needles: ReadonlyArray<string>,
): Promise<ReadonlyArray<number>> => {
  const found = stringsWith(await takeSnapshot(frame), needles)
  return [...new Set(found.flatMap(({ held }) => held))].sort((a, b) => a - b)
}

/**
 * What holds one of `needles` in the frame's heap, for the first few strings
 * found: how each is reached from the outermost object, in property names and
 * never the text. `[]` when nothing does.
 */
export const holdersInHeap = async (
  frame: Frame,
  needles: ReadonlyArray<string>,
): Promise<ReadonlyArray<string>> => {
  const heap = await takeSnapshot(frame)
  return stringsWith(heap, needles)
    .slice(0, 3)
    .map(({ node }) => describePath(heap, node))
}
