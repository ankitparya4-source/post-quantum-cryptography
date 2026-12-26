import type { ReactNode } from "react";

interface ShinyTextProps {
  children: ReactNode;
  className?: string;
}

/**
 * React Bits–style ShinyText primitive — restrained metallic sheen sweep.
 */
export function ShinyText({ children, className = "" }: ShinyTextProps) {
  return (
    <span className={`shiny-text inline-block ${className}`}>{children}</span>
  );
}
