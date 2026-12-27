/**
 * The messages above and below the fields: what an overwrite replaces (I6), a
 * retryable problem, and a submit that waits for the user's link approval
 * (L1). Browser code; pure functions of their props.
 */
import { CircleAlertIcon, InfoIcon, TriangleAlertIcon } from "lucide-react"
import { Fragment } from "react"
import { Alert, AlertDescription, AlertTitle } from "../components/ui/alert.tsx"
import type { Notice } from "./model.ts"
import { IDS, localSelected, type PartProps, SecretName } from "./parts.tsx"
import { LINK_TEXT, STORE_TEXT } from "./text.ts"

type NoticeProps = Pick<PartProps, "session" | "view"> & { readonly name: string }

/**
 * I6: what an overwrite replaces, and whether the old version is kept (1Password:
 * in the item's history; the local store: not at all).
 */
export const OverwriteWarning = ({ session, view, name }: NoticeProps) => {
  const removed = session.removedFields ?? []
  const local = localSelected(session, view)
  return (
    <Alert role={undefined} id={IDS.overwrite} className="border-warning bg-warning/12 px-3 py-2.5">
      <TriangleAlertIcon className="size-4 text-warning-text!" />
      <AlertTitle className="text-sm font-semibold text-warning-text">
        This replaces an existing secret.{" "}
      </AlertTitle>
      <AlertDescription className="text-pretty text-foreground">
        A secret named <SecretName name={name} />
        {local
          ? `${STORE_TEXT.overwriteLocalIntro}afterwards it holds only the fields in this form. `
          : " already exists in your password manager. Saving replaces the whole item: afterwards it holds only the fields in this form. "}
        {removed.length === 0 ? (
          "Every other field on the item is removed (none are known from its metadata, which can be incomplete). "
        ) : (
          <>
            {`It removes ${removed.length === 1 ? "this field" : "these fields"}: `}
            {removed.map((field, index) => (
              <Fragment key={field}>
                {index > 0 && ", "}
                <bdi className="font-mono font-medium">{field}</bdi>
              </Fragment>
            ))}
            {
              ", and any other field on the item that this form does not ask for (that list comes from the item's metadata and can be incomplete). "
            }
          </>
        )}
        {local
          ? STORE_TEXT.overwriteLocalHistory
          : "1Password keeps the previous version in the item's history."}
      </AlertDescription>
    </Alert>
  )
}

const NoticeText = ({
  notice,
  local,
  name,
}: {
  readonly notice: Notice
  readonly local: boolean
  readonly name: string
}) => {
  switch (notice) {
    case "unavailable":
      return local
        ? STORE_TEXT.localUnavailable
        : "Your password manager couldn't take the secret right now (it may be locked). Nothing was stored. Unlock it and try again."
    case "unconfirmed":
      return local ? (
        STORE_TEXT.localUnconfirmed
      ) : (
        <>
          Your values were sent, but secrets didn't confirm whether they were stored. Check your
          password manager for <SecretName name={name} /> before trying again. Trying again is safe:
          if it was stored, this page will say that it already exists or that the request is no
          longer valid.
        </>
      )
    case "rejected":
      return "Some values weren't accepted. Nothing was stored. Fix the marked fields."
  }
}

/** A retryable problem, shown above the actions while still editing. */
export const RetryNotice = ({
  session,
  view,
  name,
  notice,
}: NoticeProps & { readonly notice: Notice }) => (
  <Alert
    id={IDS.notice}
    tabIndex={-1}
    className="border-destructive/60 bg-destructive/8 outline-none"
  >
    <CircleAlertIcon className="text-destructive-text!" />
    <AlertDescription className="text-pretty text-foreground">
      <NoticeText notice={notice} local={localSelected(session, view)} name={name} />
    </AlertDescription>
  </Alert>
)

/** L1: a submit with a link waits for the user's approval in their client. */
export const LinkPending = () => (
  <Alert role={undefined} className="callout-info bg-muted/50">
    <InfoIcon />
    <AlertDescription className="text-pretty text-foreground">
      <strong>{LINK_TEXT.pending}</strong>. {LINK_TEXT.pendingDetail}
    </AlertDescription>
  </Alert>
)
