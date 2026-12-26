import { useEffect, useRef } from "react";

/**
 * Self-hosted atmospheric crimson/obsidian field matching the color grade
 * and brooding kinetic mood of the reference design without external CDNs.
 * Automatically freezes when prefers-reduced-motion: reduce is active.
 */
export function CrimsonFieldCanvas({ subtle = false }: { subtle?: boolean }) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    let width = 0;
    let height = 0;

    // Pre-seed architectural lattice planes & drifting crimson strata
    const pillars = Array.from({ length: 18 }, (_, i) => ({
      x: 0.36 + (i / 17) * 0.68,
      depth: 0.25 + (i % 5) * 0.18,
      phase: i * 0.71,
      w: 0.012 + (i % 3) * 0.01,
    }));

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas!.width = Math.floor(width * dpr);
      canvas!.height = Math.floor(height * dpr);
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function draw(t: number) {
      if (!ctx) return;
      const time = t * 0.00028;

      // Pure jet-black base
      ctx.fillStyle = "#000000";
      ctx.fillRect(0, 0, width, height);

      // Large atmospheric crimson bloom off right-center (matching reference mood)
      const g1 = ctx.createRadialGradient(
        width * (0.76 + Math.sin(time * 0.7) * 0.03),
        height * (0.44 + Math.cos(time * 0.5) * 0.04),
        width * 0.02,
        width * 0.76,
        height * 0.44,
        width * 0.52
      );
      const peak = subtle ? 0.14 : 0.42;
      g1.addColorStop(0, `rgba(200, 27, 28, ${peak})`);
      g1.addColorStop(0.28, `rgba(148, 16, 20, ${peak * 0.58})`);
      g1.addColorStop(0.62, `rgba(46, 6, 9, ${peak * 0.35})`);
      g1.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = g1;
      ctx.fillRect(0, 0, width, height);

      // Secondary lower-right ember wash
      const g2 = ctx.createRadialGradient(
        width * 0.62,
        height * 0.88,
        10,
        width * 0.62,
        height * 0.88,
        width * 0.38
      );
      g2.addColorStop(0, `rgba(190, 28, 28, ${subtle ? 0.06 : 0.22})`);
      g2.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = g2;
      ctx.fillRect(0, 0, width, height);

      // Architectural angled perspective lattice planes (right side hero structure)
      const alphaScale = subtle ? 0.28 : 1;
      ctx.save();
      for (let i = 0; i < pillars.length; i++) {
        const p = pillars[i]!;
        const drift = Math.sin(time * (0.9 + p.depth) + p.phase) * 14;
        const x = width * p.x + drift;
        const colW = width * p.w;

        const barGrad = ctx.createLinearGradient(x, 0, x, height);
        const lum = Math.min(0.62, 0.09 + p.depth * 0.34) * alphaScale;
        barGrad.addColorStop(0, "rgba(0,0,0,0)");
        barGrad.addColorStop(0.25, `rgba(200, 27, 28, ${lum * 0.7})`);
        barGrad.addColorStop(0.55, `rgba(232, 62, 58, ${lum})`);
        barGrad.addColorStop(0.85, `rgba(120, 14, 16, ${lum * 0.45})`);
        barGrad.addColorStop(1, "rgba(0,0,0,0)");

        ctx.fillStyle = barGrad;
        ctx.fillRect(x, 0, colW, height);

        // Crisp vertical razor highlight line
        ctx.fillStyle = `rgba(255, 195, 190, ${lum * 0.26})`;
        ctx.fillRect(x + colW - 1, height * 0.14, 1, height * 0.72);
      }

      // Subtle diagonal scanline mesh across right half
      ctx.strokeStyle = `rgba(255, 255, 255, ${0.032 * alphaScale})`;
      ctx.lineWidth = 1;
      const step = Math.max(44, Math.floor(height / 14));
      for (let y = 0; y < height + step; y += step) {
        const shift = ((time * 24) % step);
        ctx.beginPath();
        ctx.moveTo(width * 0.3, y + shift - step * 0.5);
        ctx.lineTo(width, y + shift - step * 2.2);
        ctx.stroke();
      }

      // Right-to-left vignette scrim so left editorial typography reads with razor contrast
      const scrim = ctx.createLinearGradient(0, 0, width * 0.72, 0);
      scrim.addColorStop(0, "#000000");
      scrim.addColorStop(0.42, "rgba(0,0,0,0.92)");
      scrim.addColorStop(0.75, "rgba(0,0,0,0.34)");
      scrim.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = scrim;
      ctx.fillRect(0, 0, width * 0.72, height);

      // Vertical top/bottom edge vignette
      const edge = ctx.createLinearGradient(0, 0, 0, height);
      edge.addColorStop(0, "rgba(0,0,0,0.55)");
      edge.addColorStop(0.18, "rgba(0,0,0,0)");
      edge.addColorStop(0.84, "rgba(0,0,0,0)");
      edge.addColorStop(1, "rgba(0,0,0,0.85)");
      ctx.fillStyle = edge;
      ctx.fillRect(0, 0, width, height);
      ctx.restore();

      if (!reduce) {
        raf = requestAnimationFrame(draw);
      }
    }

    resize();
    window.addEventListener("resize", resize);
    raf = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, [subtle]);

  return (
    <canvas
      ref={ref}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
