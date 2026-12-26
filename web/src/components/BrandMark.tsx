export function BrandMark({ className = "h-10 w-10" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 46 46"
      fill="none"
      stroke="currentColor"
      strokeWidth="3"
      className={className}
      aria-hidden="true"
    >
      <g id="lattice-arm">
        <path d="M23 0V19.5" />
        <path d="M14 10.2L23 19.2L32 10.2" />
      </g>
      <use href="#lattice-arm" transform="rotate(90 23 23)" />
      <use href="#lattice-arm" transform="rotate(180 23 23)" />
      <use href="#lattice-arm" transform="rotate(270 23 23)" />
    </svg>
  );
}

export function ArrowIcon({ className = "h-[16px] w-[20px]" }: { className?: string }) {
  return (
    <svg viewBox="0 0 21 18" fill="none" stroke="currentColor" strokeWidth="2" className={className} aria-hidden="true">
      <path d="M0 9H20.1M12.1 1L20.1 9L12.1 17" />
    </svg>
  );
}

export function ChevronIcon({ className = "h-[7px] w-[11px]" }: { className?: string }) {
  return (
    <svg viewBox="0 0 11 6" fill="none" stroke="currentColor" strokeWidth="1.7" className={className} aria-hidden="true">
      <path d="M1 1L5.5 5L10 1" />
    </svg>
  );
}
