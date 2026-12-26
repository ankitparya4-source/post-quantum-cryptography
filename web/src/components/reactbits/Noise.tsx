import { useEffect, useRef } from "react";

interface NoiseProps {
  patternAlpha?: number;
  patternRefreshInterval?: number;
  className?: string;
}

/**
 * React Bits–style Noise primitive — subtle tactile 35mm grain overlay
 * giving jet-black surfaces analog material depth without external images.
 */
export function Noise({
  patternAlpha = 11,
  patternRefreshInterval = 3,
  className = "",
}: NoiseProps) {
  const grainRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = grainRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return;

    const size = 180;
    canvas.width = size;
    canvas.height = size;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let frame = 0;
    let raf = 0;

    function drawGrain() {
      const imageData = ctx!.createImageData(size, size);
      const data = imageData.data;
      for (let i = 0; i < data.length; i += 4) {
        const val = Math.random() * 255;
        data[i] = val;
        data[i + 1] = val;
        data[i + 2] = val;
        data[i + 3] = patternAlpha;
      }
      ctx!.putImageData(imageData, 0, 0);
    }

    drawGrain();
    if (reduce) return;

    function loop() {
      if (frame % patternRefreshInterval === 0) {
        drawGrain();
      }
      frame += 1;
      raf = requestAnimationFrame(loop);
    }

    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [patternAlpha, patternRefreshInterval]);

  return (
    <canvas
      ref={grainRef}
      aria-hidden="true"
      className={`pointer-events-none fixed inset-0 z-[2] h-full w-full opacity-90 mix-blend-screen ${className}`}
      style={{ imageRendering: "pixelated" }}
    />
  );
}
