/**
 * Drives the intake form without a browser: `drive` runs its pure `update`,
 * message by message, and `render` turns a Model into the markup React writes
 * for it, as a small tree to look things up in. What needs a real DOM (events,
 * typed text, focus) is in the `*.browser.test.ts` files.
 */
import { Redacted } from "effect"
import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import {
  type FormEffect,
  IntakeFormMessage,
  type IntakeFormModel,
  type SubmitEntry,
  valueIn,
} from "../../../src/ui/form/model.ts"
import { initialModel, update } from "../../../src/ui/form/update.ts"
import { viewState } from "../../../src/ui/form/viewState.ts"
import { IntakeFormView } from "../../../src/ui/IntakeForm.tsx"
import type { IntakeFormProps, SubmitOutcome } from "../../../src/ui/session.ts"
import { makeCanary } from "../canary.ts"

// ---------------------------------------------------------------------------
// Sessions

export const token: IntakeFormProps = {
  name: "GITHUB_TOKEN",
  fields: ["value"],
  reason: "Deploy the site",
  expiresAt: Date.now() + 600_000,
  overwrite: false,
}

export const login: IntakeFormProps = {
  ...token,
  name: "STRIPE_LOGIN",
  fields: ["username", "password"],
  reason: "Check payouts",
}

/** The 1Password offer, as the server sends it when linking is possible. */
export const LINK = {
  label: "1Password secret reference",
  prefix: "op://",
  example: "op://Private/npm/token",
} as const

export const linkable: IntakeFormProps = { ...token, link: LINK }

export const DAY = 86_400

/** The local store as the server offers it (24 hours by default, 60 s to 7 days). */
export const LOCAL = {
  id: "local",
  label: "local store",
  expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 7 * DAY },
  links: false,
} as const

/** 1Password as the server offers it: a vault, no expiry, links. */
export const ONEPASSWORD = {
  id: "onepassword",
  label: "1Password",
  location: "Agents",
  links: true,
} as const

export const bothStores: IntakeFormProps = {
  ...linkable,
  storage: { providers: [LOCAL, ONEPASSWORD], defaultProvider: "local" },
}
export const localOnly: IntakeFormProps = {
  ...token,
  storage: { providers: [LOCAL], defaultProvider: "local" },
}
export const onePasswordOnly: IntakeFormProps = {
  ...linkable,
  storage: { providers: [ONEPASSWORD], defaultProvider: "onepassword" },
}

/** A reference that carries a canary, so the leak scanner knows it. */
export const reference = () => `op://Private/${makeCanary()}/password`

// ---------------------------------------------------------------------------
// Messages

const M = IntakeFormMessage

export const changed = (field: string, text: string) =>
  M.ChangedField({ field, value: Redacted.make(text) })
export const pasted = (field: string, text: string) =>
  M.PastedLines({ field, value: Redacted.make(text) })
export const untick = (field: string) => M.ToggledSecret({ field })
export const chose = (field: string, mode: "value" | "link") => M.ChoseMode({ field, mode })
export const choseStore = (provider: "local" | "onepassword") => M.ChoseStore({ provider })
export const choseLifetime = (seconds: number) => M.ChoseLifetime({ seconds })
export const SUBMIT = M.SubmittedForm()
export const CANCEL = M.ClickedCancel()
export const HIDE = M.HidPage()
export const came = (outcome: SubmitOutcome) => M.Submitted({ outcome })

// ---------------------------------------------------------------------------
// Driving `update`

export interface Driver {
  readonly model: IntakeFormModel
  /** What the last message asked for. */
  readonly effects: ReadonlyArray<FormEffect>
  readonly send: (...messages: ReadonlyArray<IntakeFormMessage>) => Driver
}

export const drive = (session: IntakeFormProps): Driver => {
  let model = initialModel(session)
  let effects: ReadonlyArray<FormEffect> = []
  const driver: Driver = {
    get model() {
      return model
    },
    get effects() {
      return effects
    },
    send: (...messages) => {
      for (const message of messages) ({ model, effects } = update(session, model, message))
      return driver
    },
  }
  return driver
}

/** What the last message submitted; throws unless it asked for a submit and nothing else. */
export const submission = ({ effects }: Pick<Driver, "effects">) => {
  const [effect, ...rest] = effects
  if (effect?._tag !== "Submit" || rest.length > 0) throw new Error("not exactly one submit")
  return effect
}

/** A submitted entry that must be a value (not a link). */
export const asValue = (entry: SubmitEntry | undefined) => {
  if (entry === undefined || !("value" in entry)) throw new Error("not a value entry")
  return entry
}

/** Every value in the Model, unwrapped (for asserting what it holds, or that it holds nothing). */
export const values = (model: Pick<IntakeFormModel, "values">) =>
  Object.fromEntries(
    Object.entries(model.values).map(([field, value]) => [field, Redacted.value(value)]),
  )

// ---------------------------------------------------------------------------
// Markup

export interface El {
  readonly tag: string
  readonly attrs: Readonly<Record<string, string>>
  readonly children: ReadonlyArray<El | string>
}

const VOID = new Set(["input", "br", "hr", "img", "meta", "link"])
const ENTITIES: Readonly<Record<string, string>> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#x27;": "'",
}
const decode = (text: string): string =>
  text.replace(/&(?:amp|lt|gt|quot|#x27);/g, (entity) => ENTITIES[entity] ?? entity)

/** Parses React's own static markup: closed tags, double-quoted attributes, five entities. */
export const parseMarkup = (html: string): El => {
  const root = { tag: "#root", attrs: {}, children: [] as Array<El | string> }
  const open = [root]
  const pattern = /<\/([a-z0-9]+)>|<([a-z0-9]+)((?:\s[a-zA-Z0-9:-]+="[^"]*")*)\/?>|([^<]+)/gy
  let end = 0
  for (const match of html.matchAll(pattern)) {
    end = match.index + match[0].length
    const parent = open.at(-1)
    if (parent === undefined) throw new Error("parseMarkup: unbalanced")
    const [, closed, tag, attrs = "", text] = match
    if (closed !== undefined) {
      if (open.pop()?.tag !== closed) throw new Error(`parseMarkup: unexpected </${closed}>`)
    } else if (tag !== undefined) {
      const el = {
        tag,
        attrs: Object.fromEntries(
          [...attrs.matchAll(/\s([a-zA-Z0-9:-]+)="([^"]*)"/g)].map((m) => [m[1], decode(m[2]!)]),
        ),
        children: [] as Array<El | string>,
      }
      parent.children.push(el)
      if (!VOID.has(tag) && !match[0].endsWith("/>")) open.push(el)
    } else if (text !== undefined) parent.children.push(decode(text))
  }
  if (end !== html.length || open.length !== 1) throw new Error("parseMarkup: not React's markup")
  return root
}

export const textOf = (node: El | string): string =>
  typeof node === "string" ? node : node.children.map(textOf).join("")

export interface Rendered {
  readonly html: string
  readonly all: (where: string | ((el: El) => boolean)) => Array<El>
  /** The one element with this tag, `.class` or property; throws for none or several. */
  readonly one: (where: string | ((el: El) => boolean)) => El
  /** The control labelled exactly `name`, through `for` or `aria-labelledby`. */
  readonly control: (name: string) => El
  /** The checkbox or radio in the label that says exactly `text`; `undefined` when there is none. */
  readonly choice: (text: string) => El | undefined
  /** The select labelled exactly `name`: itself, its options' texts and the selected ones'. */
  readonly select: (name: string) => {
    readonly el: El
    readonly offered: Array<string>
    readonly selected: Array<string>
  }
  /** The button that says exactly `text`; `undefined` when there is none. */
  readonly button: (text: string) => El | undefined
}

const descendants = (el: El): Array<El> =>
  el.children.flatMap((child) => (typeof child === "string" ? [] : [child, ...descendants(child)]))

export const classesOf = (el: El): Array<string> => (el.attrs.class ?? "").split(/\s+/)
/** The ids an attribute such as `aria-describedby` lists. */
export const idsIn = (el: El, attribute: string): Array<string> =>
  (el.attrs[attribute] ?? "").split(" ")

const parse = (html: string): Rendered => {
  const everything = descendants(parseMarkup(html))
  const all: Rendered["all"] = (where) =>
    everything.filter(
      typeof where === "function"
        ? where
        : where.startsWith(".")
          ? (el) => classesOf(el).includes(where.slice(1))
          : (el) => el.tag === where,
    )
  const one: Rendered["one"] = (where) => {
    const found = all(where)
    if (found.length !== 1) throw new Error(`${found.length} elements for ${String(where)}`)
    return found[0]!
  }
  return {
    html,
    all,
    one,
    control: (name) => {
      const label = one((el) => el.tag === "label" && textOf(el) === name && "id" in el.attrs)
      return "for" in label.attrs
        ? one((el) => el.attrs.id === label.attrs.for)
        : one((el) => idsIn(el, "aria-labelledby").includes(label.attrs.id!))
    },
    select: (name) => {
      const label = one((el) => el.tag === "label" && textOf(el) === name)
      const el = one((e) => e.tag === "select" && e.attrs.id === label.attrs.for)
      const options = descendants(el).filter((e) => e.tag === "option")
      const selected = options.filter((option) => "selected" in option.attrs)
      return { el, offered: options.map(textOf), selected: selected.map(textOf) }
    },
    choice: (text) =>
      all("label")
        .filter((el) => textOf(el) === text)
        .flatMap(descendants)
        .find((el) => el.tag === "input"),
    button: (text) => all("button").find((el) => textOf(el) === text),
  }
}

/** The form's markup for `model`, as React writes it: on the local page, or in the chat. */
export const render = (
  session: IntakeFormProps,
  model: IntakeFormModel,
  inChat = false,
): Rendered => {
  const view = viewState(session, model)
  const readValue = (field: string) => valueIn(model, field)
  const props = { session, view, send: () => {}, readValue, inChat }
  return parse(renderToStaticMarkup(createElement(IntakeFormView, props)))
}
