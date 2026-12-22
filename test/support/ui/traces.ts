/**
 * Where a typed value left a trace in a document (I9), and which `<style>`
 * and `<script>` elements a document ever got (I4), for the real-browser
 * tests of the intake form.
 */
import type { Frame } from "playwright-core"

export interface Traces {
  /**
   * Where one of the values is, as `attribute value of input` and so on, and
   * where React holds a `Redacted` of whatever text; `[]` when nowhere.
   */
  readonly found: ReadonlyArray<string>
  /** How many objects of React's own (props, state, fibers) were looked through. */
  readonly reactObjects: number
  /** Whether that search saw `marker`, which the form does hold: it reached the props. */
  readonly reachedMarker: boolean
  /** The text controls' own `value` properties, the one place a value may be. */
  readonly controls: ReadonlyArray<string>
}

/**
 * Looks for any of `values` in every attribute, text node and piece of markup
 * of the frame's document, in what a selector can match, and in everything
 * React keeps about the form: from the props and fibers React hangs on the
 * elements through every property, map, set and hook state they lead to, the
 * render before the current one included (not through closures, and not into
 * the DOM nodes themselves; for those, `heap.ts`). A `Redacted` keeps its text
 * where this cannot look, so React may not hold one at all.
 */
export const valueTraces = (
  frame: Frame,
  values: ReadonlyArray<string>,
  marker: string,
): Promise<Traces> =>
  frame.evaluate(
    ([needles, known]) => {
      const found = new Set<string>()
      const has = (text: string) => needles.some((needle) => text.includes(needle))
      const elements = [...document.querySelectorAll("*")]
      for (const element of elements) {
        const tag = element.tagName.toLowerCase()
        for (const { name, value } of element.attributes) {
          if (has(value) || has(name)) found.add(`attribute ${name} of ${tag}`)
        }
      }
      const texts = document.createTreeWalker(document, NodeFilter.SHOW_ALL)
      for (let node = texts.nextNode(); node !== null; node = texts.nextNode()) {
        if (has(node.nodeValue ?? "")) found.add(`${node.nodeName} in ${node.parentNode?.nodeName}`)
      }
      if (has(document.documentElement.outerHTML)) found.add("the document's markup")
      for (const control of document.querySelectorAll("input, textarea")) {
        const { defaultValue } = control as HTMLInputElement | HTMLTextAreaElement
        if (has(defaultValue)) found.add(`defaultValue of ${control.tagName.toLowerCase()}`)
      }

      let reachedMarker = false
      const seen = new Set<object>()
      const queue: Array<readonly [object, string]> = []
      const visit = (value: unknown, path: string) => {
        if (typeof value === "string") {
          if (value === known) reachedMarker = true
          if (has(value)) found.add(`React: ${path}`)
        } else if (
          ((typeof value === "object" && value !== null) || typeof value === "function") &&
          !(value instanceof Node) &&
          value !== window &&
          !seen.has(value)
        ) {
          seen.add(value)
          queue.push([value, path])
        }
      }
      for (const element of elements) {
        for (const key of Object.getOwnPropertyNames(element)) {
          if (!key.startsWith("__react")) continue
          const kind = key.slice(0, key.indexOf("$"))
          visit(
            (element as unknown as Record<string, unknown>)[key],
            `${kind} of ${element.tagName.toLowerCase()}`,
          )
        }
      }
      for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
        const [object, path] = next
        // The path names where the search started and the last property.
        const from = path.split(" > ")[0]
        if ("~effect/Redacted" in object) found.add(`React: ${path}, a Redacted`)
        if (object instanceof Map) {
          for (const [key, value] of object) {
            visit(key, `${from} > a map's key`)
            visit(value, `${from} > a map's value`)
          }
        }
        if (object instanceof Set) for (const value of object) visit(value, `${from} > a set`)
        for (const key of Reflect.ownKeys(object)) {
          const name = String(key)
          if (has(name)) found.add(`React: ${from} > the property name ${name}`)
          const descriptor = Object.getOwnPropertyDescriptor(object, key)
          if (descriptor !== undefined && "value" in descriptor) {
            visit(descriptor.value, `${from} > ${name}`)
          }
        }
      }
      return {
        found: [...found].sort(),
        reactObjects: seen.size,
        reachedMarker,
        controls: [
          ...document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
            'input:not([type="checkbox"], [type="radio"]), textarea',
          ),
        ].map((control) => control.value),
      }
    },
    [values, marker] as const,
  )

/**
 * An init script (`context.addInitScript(recordInsertions)`): records, from
 * before the document is parsed, every element that could bring in styles or
 * code, every inline `style` attribute parsed or set as one, and every rule or
 * sheet added through the CSSOM. Read by `insertions`.
 */
export const recordInsertions = () => {
  const log: Array<string> = []
  Object.defineProperty(window, "__insertions", { value: log })
  const watched = "style, script, link, iframe, object, embed, base"
  // An element can be in the record of its parent's insertion and in one of its own.
  const seen = new WeakSet<Element>()
  const note = (node: Node) => {
    if (!(node instanceof Element)) return
    for (const element of [node, ...node.querySelectorAll("*")]) {
      if (seen.has(element)) continue
      seen.add(element)
      if (element.matches(watched)) log.push(element.tagName.toLowerCase())
      if (element.hasAttribute("style")) log.push(`style attribute of ${element.tagName}`)
    }
  }
  new MutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) note(node)
      if (record.type === "attributes" && record.target instanceof Element) {
        log.push(`style attribute of ${record.target.tagName}`)
      }
    }
  }).observe(document, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style"],
  })
  for (const name of ["insertRule", "replace", "replaceSync"] as const) {
    const original = CSSStyleSheet.prototype[name] as (...args: Array<unknown>) => unknown
    Object.defineProperty(CSSStyleSheet.prototype, name, {
      configurable: true,
      writable: true,
      value(this: CSSStyleSheet, ...args: Array<unknown>) {
        log.push(`CSSStyleSheet.${name}`)
        return original.apply(this, args)
      },
    })
  }
}

/** What `recordInsertions` saw in `frame`, in order; an adopted stylesheet counts too. */
export const insertions = (frame: Frame): Promise<Array<string>> =>
  frame.evaluate(() => [
    ...((window as unknown as { __insertions?: Array<string> }).__insertions ?? [
      "insertion recorder missing",
    ]),
    ...document.adoptedStyleSheets.map(() => "adopted stylesheet"),
  ])

export interface Contrast {
  readonly text: string
  /** WCAG 2 contrast ratio of the text with what is drawn behind it. */
  readonly ratio: number
}

/**
 * The contrast of every visible text in `frame`, lowest first. What is behind a text
 * is every ancestor's background colour painted over the last; the colours
 * are read back from a canvas, so any CSS colour syntax counts as drawn. A
 * select counts with the text it shows when closed, in its own colours, and
 * with every option in the option's, as the open list is drawn. Text of
 * disabled controls (which WCAG exempts) and text only for assistive
 * technology is left out.
 */
export const textContrasts = (frame: Frame): Promise<Array<Contrast>> =>
  frame.evaluate(async () => {
    // A colour on its way to another one is neither. An animation the browser
    // cancels rejects, and another may have taken its place: look again.
    const running = () => document.getAnimations().filter((a) => a.playState === "running")
    while (running().length > 0) await Promise.allSettled(running().map((a) => a.finished))
    const context = document.createElement("canvas").getContext("2d", { willReadFrequently: true })
    if (context === null) throw new Error("no canvas")
    const luminance = () => {
      const [r = 0, g = 0, b = 0] = [...context.getImageData(0, 0, 1, 1).data].map((byte) => {
        const c = byte / 255
        return c <= 0.040_45 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
      })
      return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }
    const paint = (color: string) => {
      context.fillStyle = color
      context.fillRect(0, 0, 1, 1)
    }
    const all: Array<{ text: string; ratio: number }> = []
    const measure = (text: string, element: Element, backgrounds: ReadonlyArray<Element>) => {
      // The canvas behind a page: white or, with a dark colour scheme, near black.
      paint(getComputedStyle(document.documentElement).colorScheme === "dark" ? "#121212" : "white")
      for (const each of backgrounds) paint(getComputedStyle(each).backgroundColor)
      const behind = luminance()
      paint(getComputedStyle(element).color)
      const front = luminance()
      const ratio = (Math.max(front, behind) + 0.05) / (Math.min(front, behind) + 0.05)
      all.push({ text, ratio })
    }
    /** `element` and everything it is in, outermost first. */
    const chain = (element: Element) => {
      const found: Array<Element> = []
      for (let at: Element | null = element; at !== null; at = at.parentElement) found.unshift(at)
      return found
    }
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const element = node.parentElement
      const text = (node.nodeValue ?? "").trim()
      if (element === null || text === "" || element.matches("script, style, :disabled")) continue
      if (element.closest(".sr-only, :disabled") !== null || !element.checkVisibility()) continue
      measure(text, element, chain(element))
    }
    for (const select of document.querySelectorAll<HTMLSelectElement>("select:enabled")) {
      if (!select.checkVisibility()) continue
      measure(select.selectedOptions[0]?.text ?? "", select, chain(select))
      for (const option of select.options) measure(option.text, option, [option])
    }
    return all.sort((a, b) => a.ratio - b.ratio)
  })
