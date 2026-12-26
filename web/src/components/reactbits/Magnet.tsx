import { useRef, useState, type MouseEvent, type ReactNode } from "react";

interface MagnetProps {
  children: ReactNode;
  padding?: number;
  magnetStrength?: number;
  className?: string;
}

/**
 * React Bits–style Magnet micro-interaction for primary high-intent CTAs.
 */
export function Magnet({
  children,
  padding = 48,
  magnetStrength = 4,
  className = "",
}: MagnetProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [offset, setOffset] = useState({ x: 0, y: 0 });

  function handleMove(e: MouseEvent<HTMLDivElement>) {
    if (!ref.current) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const rect = ref.current.getBoundingClientRect();
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const dx = e.clientX - cx;
    const dy = e.clientY - cy;
    if (Math.abs(dx) < rect.width / 2 + padding && Math.abs(dy) < rect.height / 2 + padding) {
      setOffset({ x: dx / magnetStrength, y: dy / magnetStrength });
    } else {
      setOffset({ x: 0, y: 0 });
    }
  }

  return (
    <div
      ref={ref}
      onMouseMove={handleMove}
      onMouseLeave={() => setOffset({ x: 0, y: 0 })}
      className={`inline-block ${className}`}
    >
      <div
        style={{
          transform: `translate3d(${offset.x}px, ${offset.y}px, 0)`,
          transition:
            offset.x === 0 && offset.y === 0
              ? "transform 0.45s cubic-bezier(0.16, 1, 0.3, 1)"
              : "transform 0.14s ease-out",
        }}
      >
        {children}
      </div>
    </div>
  );
}
