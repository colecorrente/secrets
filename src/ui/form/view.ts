/**
 * The intake form's view: header, the agent's reason, the overwrite callout,
 * the fields, the actions, the notice and the final outcome. Browser code;
 * pure functions of the Model and props.
 *
 * - I9: agent-supplied text (the name, field names, the reason) goes through
 *   `text.ts` and is only ever a text child, never markup or an attribute
 *   that acts.
 * - I9: a value is unwrapped here only to fill its own `<input>`. Inputs
 *   carry no `name` attribute, so a browser form payload holds nothing
 *   (only the link choice's radios have one, for grouping: their values are
 *   `link` and `value`).
 * - S5: each field has a "Secret" checkbox; a secret field is a password
 *   input with show/hide, a plain one says what being shown means.
 * - L2: with a link offer, a field whose text starts with its prefix gets a
 *   required radio group ("link" or "value", nothing preselected). In link
 *   mode the Secret checkbox and show/hide are gone and the input is plain
 *   text, so the user can check the reference; it is still shown only in its
 *   own input (I9). The offer's label and example go through `text.ts`.
 * - Submit is the button's `click` and Enter in a field, never only the
 *   form's `submit` event (see `formView`).
 */
import { Redacted } from "effect"
import { Html } from "effect/ui/html"
import { MIN_SENSITIVE_LENGTH } from "../../domain/limits.ts"
import type { IntakeFormProps } from "../session.ts"
import { type FieldMode, fieldMode, problemText, shownProblem } from "./checks.ts"
import {
  EMPTY_VALUE,
  type FinalPhase,
  IntakeFormDef,
  IntakeFormMessage,
  type IntakeFormModel,
  isSecret,
  type Notice,
  NoticeText,
  OutcomeHeading,
} from "./model.ts"
import {
  displayName,
  displayText,
  ELLIPSIS,
  formatExpiry,
  LINK_TEXT,
  MAX_LINK_EXAMPLE_DISPLAY,
  MAX_LINK_LABEL_DISPLAY,
  MAX_REASON_DISPLAY,
} from "./text.ts"

const FieldInput = Html.ref("IntakeForm.field", "input")

/** `name` must already have been through `displayName`. */
const secretName = IntakeFormDef.fragment((h, name: string) =>
  h.bdi.class("secret-name").children(name),
)

const header = IntakeFormDef.fragment((h, name: string) =>
  h.header
    .class("intake-header")
    .children(
      h.p.class("eyebrow").children("secrets \u00B7 new secret"),
      h.h1
        .attr("id", h.id("title"))
        .children("Store ", secretName(h, name), " in your password manager"),
      h.p
        .class("lede")
        .children(
          "What you type here goes straight to your password manager. The AI agent is never given it.",
        ),
    ),
)

const reasonSection = IntakeFormDef.fragment((h) => {
  const reason = displayText(h.props.reason, MAX_REASON_DISPLAY)
  return h.section
    .class("reason")
    .attr("aria-labelledby", h.id("reason-label"))
    .children(
      h.h2.attr("id", h.id("reason-label")).children("The agent's reason"),
      h.p
        .class("reason-note")
        .children(
          "Written by the AI agent, not by secrets. It may be wrong or misleading. Don't untick Secret, or type anything other than what this form asks for, because it says so.",
        ),
      h.blockquote
        .class("reason-text")
        .attr("dir", "auto")
        .children(reason.text === "" ? h.em("(no reason given)") : reason.text),
      reason.cut ? h.p.class("reason-note").children("(Shortened for display.)") : null,
    )
})

/** I6: what an overwrite replaces, and that the item's history keeps the old version. */
const overwriteCallout = IntakeFormDef.fragment((h, name: string) => {
  const removed = h.props.removedFields ?? []
  return h.div
    .class("callout callout-warning")
    .attr("id", h.id("overwrite"))
    .children(
      h.strong("This replaces an existing secret. "),
      "A secret named ",
      secretName(h, name),
      " already exists in your password manager. Saving replaces the whole item: " +
        "afterwards it holds only the fields in this form. ",
      removed.length === 0
        ? "Every other field on the item is removed (none are known from its metadata, " +
            "which can be incomplete). "
        : `It removes ${removed.length === 1 ? "this field" : "these fields"}: `,
      ...(removed.length === 0
        ? []
        : [
            ...removed.flatMap((f, i) => {
              const shown = h.bdi.class("field-name").children(f)
              return i === 0 ? [shown] : [", ", shown]
            }),
            ", and any other field on the item that this form does not ask for (that " +
              "list comes from the item's metadata and can be incomplete). ",
          ]),
      "1Password keeps the previous version in the item's history.",
    )
})

/**
 * L2: the required choice for a field whose text starts with the link prefix.
 * A real radio group (shared `name`, so arrow keys move within it and Tab
 * stops once); nothing is checked until the user picks.
 */
const modeChoice = IntakeFormDef.fragment(
  (
    h,
    fieldName: string,
    shownName: string,
    mode: FieldMode,
    errorId: string | null,
    submitting: boolean,
  ) => {
    const label = displayText(h.props.link?.label ?? "", MAX_LINK_LABEL_DISPLAY).text
    const group = h.id(`mode-${fieldName}`)
    const option = (value: "link" | "value", text: string) =>
      h.label.class("mode-option").children(
        h.input
          .attrs({ type: "radio", name: group, value, required: "" })
          .checked(mode === value)
          .disabled(submitting)
          .on("change", ({ checked }) =>
            checked ? IntakeFormMessage.ChoseMode({ field: fieldName, mode: value }) : undefined,
          ),
        ` ${text}`,
        h.span.class("visually-hidden").children(` (${shownName})`),
      )
    return h.fieldset
      .class("mode-choice")
      .attrs({
        "aria-describedby": errorId ?? undefined,
        "aria-invalid": mode === "undecided" && errorId !== null ? "true" : undefined,
      })
      .children(
        h.legend.children(
          LINK_TEXT.legendStart,
          h.bdi.class("link-label").children(label),
          LINK_TEXT.legendEnd,
          h.span.class("visually-hidden").children(` (${shownName})`),
        ),
        option("link", LINK_TEXT.chooseLink),
        option("value", LINK_TEXT.chooseValue),
      )
  },
)

const fieldHint = IntakeFormDef.fragment((h, mode: FieldMode, secret: boolean) => {
  if (mode === "link") {
    const example = displayText(h.props.link?.example ?? "", MAX_LINK_EXAMPLE_DISPLAY).text
    return [
      LINK_TEXT.linkHint,
      example === ""
        ? null
        : h.span.class("link-example").children(" ", LINK_TEXT.example, h.code(example)),
    ]
  }
  if (mode === "undecided") return [LINK_TEXT.undecidedHint]
  return [
    secret
      ? `Secret: hidden as you type and masked if a command prints it. At least ${MIN_SENSITIVE_LENGTH} characters.`
      : `Not secret: shown as you type. The agent is still never given it, but if a command prints it and it is shorter than ${MIN_SENSITIVE_LENGTH} characters, the agent can read it in the output. Only for values like a username.`,
  ]
})

const fieldView = IntakeFormDef.fragment(
  (h, model: IntakeFormModel, fieldName: string, submitting: boolean) => {
    const id = h.id(`field-${fieldName}`)
    const shownName = displayName(fieldName)
    const mode = fieldMode(h.props.link, model, fieldName)
    const linked = mode === "link"
    // A linked field is always sensitive server-side (S5); the form has
    // nothing to mask, since a reference is not a value.
    const secret = !linked && isSecret(model, fieldName)
    const problem = shownProblem(h.props.link, model, fieldName)
    const revealed = secret && model.revealed.includes(fieldName)
    const errorId = problem !== undefined ? h.id(`error-${fieldName}`) : null
    const value = model.values[fieldName] ?? EMPTY_VALUE
    const describedBy = [h.id(`hint-${fieldName}`), errorId].filter((x) => x !== null).join(" ")
    return h.div
      .class(linked ? "field field-link" : secret ? "field" : "field field-plain")
      .key(fieldName)
      .children(
        h.div.class("field-head").children(
          h.label.attr("for", id).children(h.span.class("field-name").children(shownName)),
          linked
            ? h.span.class("badge badge-link").children(LINK_TEXT.badge)
            : h.label
                .class(secret ? "secret-toggle badge badge-secret" : "secret-toggle badge")
                .children(
                  h.input
                    .attrs({ type: "checkbox", "aria-describedby": h.id(`hint-${fieldName}`) })
                    .checked(secret)
                    .disabled(submitting)
                    .on("click", IntakeFormMessage.ToggledSecret({ field: fieldName })),
                  " Secret",
                  h.span.class("visually-hidden").children(` (${shownName})`),
                ),
        ),
        h.div.class("input-row").children(
          h.input
            .ref(FieldInput.at(fieldName))
            .attrs({
              id,
              type: secret && !revealed ? "password" : "text",
              autocomplete: secret && !linked ? "new-password" : "off",
              spellcheck: "false",
              autocapitalize: "off",
              autocorrect: "off",
              "data-1p-ignore": "",
              "data-lpignore": "true",
              required: "",
              "aria-required": "true",
              "aria-invalid": problem !== undefined ? "true" : undefined,
              "aria-describedby": describedBy,
            })
            .value(Redacted.value(value))
            .disabled(submitting)
            .on("input", ({ value: typed }) =>
              IntakeFormMessage.ChangedField({ field: fieldName, value: Redacted.make(typed) }),
            )
            .on("blur", IntakeFormMessage.LeftField({ field: fieldName }))
            // Enter submits. Not through the form's `submit` event: see
            // `formView`.
            .on(
              "keydown",
              ({ key, composing }) =>
                key === "Enter" && !composing ? IntakeFormMessage.SubmittedForm() : undefined,
              { preventDefault: true },
            ),
          secret
            ? h.button
                .class("reveal")
                .attrs({
                  type: "button",
                  "aria-controls": id,
                  "aria-pressed": revealed ? "true" : "false",
                })
                .disabled(submitting)
                .on("click", IntakeFormMessage.ToggledReveal({ field: fieldName }))
                .children(
                  revealed ? "Hide" : "Show",
                  h.span.class("visually-hidden").children(` ${shownName}`),
                )
            : null,
        ),
        mode === "plain" ? null : modeChoice(h, fieldName, shownName, mode, errorId, submitting),
        h.p
          .class(secret || mode !== "plain" ? "hint" : "hint hint-warning")
          .attr("id", h.id(`hint-${fieldName}`))
          .children(...fieldHint(h, mode, secret)),
        problem !== undefined
          ? h.p
              .class("error")
              .attr("id", errorId ?? undefined)
              .children(problemText(problem))
          : null,
      )
  },
)

/** A retryable problem, shown above the actions while still editing. */
const noticeView = IntakeFormDef.fragment((h, notice: Notice, name: string) => {
  const p = h.p
    .ref(NoticeText)
    .class("callout callout-error")
    .attrs({ role: "alert", tabindex: "-1" })
  switch (notice) {
    case "unavailable":
      return p.children(
        "Your password manager couldn't take the secret right now (it may be locked). Nothing was stored. Unlock it and try again.",
      )
    case "unconfirmed":
      return p.children(
        "Your values were sent, but secrets didn't confirm whether they were stored. Check your password manager for ",
        secretName(h, name),
        " before trying again. Trying again is safe: if it was stored, this page will say the request is no longer valid.",
      )
    case "rejected":
      return p.children(
        "Some values weren't accepted. Nothing was stored. Fix the fields marked below.",
      )
  }
})

/** Whether the submit carries a link (L1: the user then has a prompt to answer). */
const carriesLink = (
  link: IntakeFormProps["link"],
  model: IntakeFormModel,
  fields: ReadonlyArray<string>,
) => fields.some((field) => fieldMode(link, model, field) === "link")

const formView = IntakeFormDef.fragment((h, model: IntakeFormModel, name: string) => {
  const props = h.props
  const submitting = model.phase === "submitting"
  const linking = submitting && carriesLink(props.link, model, props.fields)
  return (
    h.form
      .class("intake-form")
      .attrs({
        novalidate: "",
        "aria-labelledby": h.id("title"),
        "aria-busy": submitting ? "true" : "false",
      })
      // A sandboxed iframe without `allow-forms` (MCP Apps hosts only have to
      // grant `allow-scripts allow-same-origin`) blocks form submission before
      // `submit` fires, so the button and Enter send the message themselves.
      // The handler stays for any submission that does fire.
      .on("submit", IntakeFormMessage.SubmittedForm())
      .children(
        ...props.fields.map((field) => fieldView(h, model, field, submitting)),
        model.notice === null ? null : noticeView(h, model.notice, name),
        linking
          ? h.p
              .class("callout callout-info")
              .children(h.strong(LINK_TEXT.pending), ". ", LINK_TEXT.pendingDetail)
          : null,
        h.p
          .class("meta")
          .children(
            `This request expires at ${formatExpiry(props.expiresAt)}. `,
            "Nothing is sent until you choose ",
            h.strong(props.overwrite ? "Replace secret" : "Store secret"),
            ".",
          ),
        h.div.class("actions").children(
          h.button
            .class("primary")
            .attrs({
              type: "button",
              "aria-describedby": props.overwrite ? h.id("overwrite") : undefined,
            })
            .disabled(submitting)
            .on("click", IntakeFormMessage.SubmittedForm())
            .children(
              linking
                ? LINK_TEXT.pendingButton
                : submitting
                  ? `Storing${ELLIPSIS}`
                  : props.overwrite
                    ? "Replace secret"
                    : "Store secret",
            ),
          h.button
            .class("secondary")
            .attr("type", "button")
            .disabled(submitting)
            .on("click", IntakeFormMessage.ClickedCancel())
            .children("Cancel"),
        ),
      )
  )
})

/** Shown instead of "Nothing was stored" when an earlier attempt may have stored. */
const uncertainNote = IntakeFormDef.fragment((h, name: string) =>
  h.p.children(
    "An earlier attempt from this page may have reached secrets: check your password manager for ",
    secretName(h, name),
    " before asking again.",
  ),
)

/** The result that replaces the form. No value is in the Model by then. */
const outcomeView = IntakeFormDef.fragment(
  (h, model: IntakeFormModel, phase: FinalPhase, name: string) => {
    const n = secretName(h, name)
    const uncertain = model.uncertain
    const plain = Object.entries(model.secret)
      .filter(([field, secret]) => !secret && model.mode[field] !== "link")
      .map(([field]) => displayName(field))
    const tone =
      phase === "stored"
        ? "success"
        : phase === "cancelled" ||
            phase === "expired" ||
            phase === "confirming" ||
            phase === "declined"
          ? "neutral"
          : "error"
    const section = h.section
      .class(`outcome outcome-${tone}`)
      .attrs({ role: tone === "success" || phase === "confirming" ? "status" : "alert" })
    const heading = (title: string) =>
      h.h2.ref(OutcomeHeading).attr("tabindex", "-1").children(title)
    const close = h.p.class("close-hint").children("You can close this page.")
    switch (phase) {
      case "stored":
        return section.children(
          heading("Stored"),
          h.p.children(
            n,
            " is now in your password manager. The agent can use it without ever being given it.",
          ),
          plain.length === 0
            ? null
            : h.p.children(
                `You marked ${plain.join(", ")} as not secret: a value shorter than ${MIN_SENSITIVE_LENGTH} characters there can show up in command output the agent reads.`,
              ),
          close,
        )
      case "gone":
        return section.children(
          heading("This request is no longer valid"),
          h.p.children(
            "The request to store ",
            n,
            uncertain
              ? " has expired or was already used."
              : " has expired or was already used. Nothing from this page was stored. Ask the agent to make a new request.",
          ),
          uncertain ? uncertainNote(h, name) : null,
          close,
        )
      case "exists":
        return section.children(
          heading("A secret with this name already exists"),
          h.p.children(
            "Nothing was changed: ",
            n,
            " is already in your password manager, and this request didn't ask to replace it.",
          ),
          close,
        )
      case "expired":
        return section.children(
          heading("This request has expired"),
          uncertain
            ? uncertainNote(h, name)
            : h.p.children("Nothing was stored for ", n, ". Ask the agent to make a new request."),
          close,
        )
      case "cancelled":
        return section.children(
          heading("Cancelled"),
          uncertain ? uncertainNote(h, name) : h.p.children("Nothing was stored for ", n, "."),
          close,
        )
      case "confirming":
        return section.children(
          heading(LINK_TEXT.confirmingTitle),
          h.p.children(LINK_TEXT.confirmingBody),
          close,
        )
      case "declined":
        return section.children(
          heading(LINK_TEXT.declinedTitle),
          h.p.children(LINK_TEXT.declinedBody, n, LINK_TEXT.askAgain),
          close,
        )
      case "failed":
        return section.children(
          heading(LINK_TEXT.failedTitle),
          h.p.children(LINK_TEXT.failedBody, n, LINK_TEXT.askAgain),
          close,
        )
      case "notRunning":
        return section.children(
          heading("secrets is no longer running"),
          h.p.children(
            "This page checks that it is talking to the secrets tool before it sends anything, and the tool didn't answer. Nothing was sent. If the agent still needs ",
            n,
            ", ask it for a new link.",
          ),
          uncertain ? uncertainNote(h, name) : null,
          close,
        )
    }
  },
)

/** While editing or submitting: the form. Otherwise: "Cancelling\u2026" or the outcome. */
export const intakeFormView = IntakeFormDef.view((h, model) => {
  const name = displayName(h.props.name)
  const main = h.main.class("intake").attr("aria-labelledby", h.id("title"))

  if (model.phase !== "editing" && model.phase !== "submitting") {
    return main.children(
      header(h, name),
      model.phase === "cancelling"
        ? h.p.attrs({ role: "status" }).children(`Cancelling${ELLIPSIS}`)
        : outcomeView(h, model, model.phase, name),
    )
  }

  const submitting = model.phase === "submitting"
  const linking = submitting && carriesLink(h.props.link, model, h.props.fields)
  return main.children(
    header(h, name),
    reasonSection(h),
    h.props.overwrite ? overwriteCallout(h, name) : null,
    formView(h, model, name),
    h.p
      .class("visually-hidden")
      .attrs({ role: "status", "aria-live": "polite" })
      .children(linking ? LINK_TEXT.pending : submitting ? `Storing the secret${ELLIPSIS}` : ""),
  )
})
