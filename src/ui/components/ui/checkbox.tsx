import { cn } from "cn"
import { CheckIcon } from "lucide-react"

/**
 * base-mira's Checkbox, but drawn on the native `<input type="checkbox">`.
 * Base UI's is a focusable `<span role="checkbox">` beside a hidden input: two
 * elements for one choice. Here the control that has the focus, the label, the
 * role and the state is the browser's own. The classes are the registry's,
 * with `checked:` where it has `data-checked:`, a border that can be told
 * from the background when it is not checked, and a gap before the focus ring.
 */
function Checkbox({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return (
    <span data-slot="checkbox-control" className="relative inline-flex size-4 shrink-0">
      <input
        type="checkbox"
        data-slot="checkbox"
        className={cn(
          "peer size-4 shrink-0 cursor-[inherit] appearance-none rounded-[4px] border border-ring/80 transition-shadow outline-none checked:border-primary checked:bg-primary focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-card disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-2 aria-invalid:ring-destructive/20 dark:bg-input/30 dark:checked:bg-primary dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 forced-colors:appearance-auto",
          className,
        )}
        {...props}
      />
      <CheckIcon className="pointer-events-none absolute inset-0 m-auto size-3.5 text-primary-foreground opacity-0 peer-checked:opacity-100 peer-checked:peer-disabled:opacity-50 forced-colors:hidden" />
    </span>
  )
}

export { Checkbox }
