import { cn } from "cn"
import { ChevronDownIcon } from "lucide-react"

/**
 * base-mira's NativeSelect: a `<select>` that opens the browser's own list.
 * Not Base UI's Select: that one adds a `<style>`, which the CSP refuses
 * (I4), and draws its list inside the document, where the MCP App's frame
 * would cut it off. The text size is `input.tsx`'s. With forced colours the
 * browser draws its own arrow. An option names the system's colours, which
 * follow `color-scheme`, so the open list can be read in both schemes.
 */
function NativeSelect({ className, ...props }: Omit<React.ComponentProps<"select">, "size">) {
  return (
    <div
      data-slot="native-select-wrapper"
      className={cn("relative w-full has-[select:disabled]:opacity-50", className)}
    >
      <select
        data-slot="native-select"
        className="h-7 w-full min-w-0 appearance-none rounded-md border border-input bg-input/20 py-0.5 pr-6 pl-2 text-sm transition-colors outline-none select-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30 disabled:pointer-events-none disabled:cursor-not-allowed aria-invalid:border-destructive aria-invalid:ring-2 aria-invalid:ring-destructive/20 md:text-xs/relaxed dark:bg-input/30 dark:hover:bg-input/50 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 forced-colors:appearance-auto"
        {...props}
      />
      <ChevronDownIcon
        data-slot="native-select-icon"
        className="pointer-events-none absolute top-1/2 right-1.5 size-3.5 -translate-y-1/2 text-muted-foreground select-none forced-colors:hidden"
      />
    </div>
  )
}

function NativeSelectOption({ className, ...props }: React.ComponentProps<"option">) {
  return (
    <option
      data-slot="native-select-option"
      className={cn("bg-[Canvas] text-[CanvasText]", className)}
      {...props}
    />
  )
}

export { NativeSelect, NativeSelectOption }
