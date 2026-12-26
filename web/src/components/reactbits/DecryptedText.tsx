import { useEffect, useState } from "react";

interface DecryptedTextProps {
  text: string;
  speed?: number;
  maxIterations?: number;
  characters?: string;
  className?: string;
  animateOn?: "mount" | "hover";
}

const DEFAULT_CHARS = "0123456789ABCDEF#/:_-";

/**
 * React Bits–style DecryptedText primitive (self-owned, zero deps).
 * Scrambles glyphs briefly before resolving into the target string.
 * Immediately renders final text when prefers-reduced-motion: reduce is active.
 */
export function DecryptedText({
  text,
  speed = 32,
  maxIterations = 12,
  characters = DEFAULT_CHARS,
  className = "",
  animateOn = "mount",
}: DecryptedTextProps) {
  const [display, setDisplay] = useState(text);
  const [trigger, setTrigger] = useState(0);

  useEffect(() => {
    const reduce =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce || (animateOn === "hover" && trigger === 0)) {
      setDisplay(text);
      return;
    }

    let iteration = 0;
    const interval = window.setInterval(() => {
      iteration += 1;
      const revealedCount = Math.floor((iteration / maxIterations) * text.length);
      const next = text
        .split("")
        .map((char, idx) => {
          if (char === " " || char === "/" || char === "·" || idx < revealedCount) {
            return char;
          }
          return characters[Math.floor(Math.random() * characters.length)] ?? char;
        })
        .join("");
      setDisplay(next);

      if (iteration >= maxIterations) {
        window.clearInterval(interval);
        setDisplay(text);
      }
    }, speed);

    return () => window.clearInterval(interval);
  }, [text, speed, maxIterations, characters, animateOn, trigger]);

  return (
    <span
      className={className}
      onMouseEnter={animateOn === "hover" ? () => setTrigger((t) => t + 1) : undefined}
      aria-label={text}
    >
      <span aria-hidden="true">{display}</span>
    </span>
  );
}
