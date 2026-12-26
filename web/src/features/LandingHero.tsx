import { useEffect, useState } from "react";
import { ArrowIcon, BrandMark, ChevronIcon } from "../components/BrandMark";
import { CrimsonFieldCanvas } from "../components/CrimsonFieldCanvas";
import { DecryptedText, Magnet, Noise, ShinyText } from "../components/reactbits";
import type { NavId } from "../components/AppShell";

interface LandingHeroProps {
  onEnter: (target: NavId) => void;
  tokenMode: "RS256" | "Ed25519" | "ML-DSA-65";
  legacyCount: number;
  readinessScore: number | null;
}

export function LandingHero({
  onEnter,
  tokenMode,
  legacyCount,
  readinessScore,
}: LandingHeroProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [entered, setEntered] = useState(false);

  useEffect(() => {
    const id = requestAnimationFrame(() => setEntered(true));
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      cancelAnimationFrame(id);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  const navLinks: Array<{ label: string; target: NavId; chevron?: boolean }> = [
    { label: "Overview", target: "overview" },
    { label: "Vault", target: "vault", chevron: true },
    { label: "Scanner", target: "scanner", chevron: true },
    { label: "Lab", target: "lab" },
    { label: "Policy", target: "settings" },
  ];

  return (
    <div className="relative min-h-screen w-full overflow-hidden bg-black text-white">
      <CrimsonFieldCanvas />
      <Noise patternAlpha={11} patternRefreshInterval={3} />

      <div className="relative z-10 flex min-h-screen flex-col justify-between px-6 py-7 md:px-14 md:py-8 lg:px-16">
        {/* Top Bar matching cyber-layer.html */}
        <header className="flex items-center justify-between">
          <button
            type="button"
            onClick={() => onEnter("overview")}
            className={`transition-all duration-700 ease-out ${
              entered ? "scale-100 opacity-100" : "scale-90 opacity-0"
            }`}
            aria-label="Enter PQC Agility Console"
          >
            <BrandMark className="h-10 w-10 text-white md:h-11 md:w-11" />
          </button>

          <nav
            aria-label="Primary"
            className="hidden items-center gap-10 font-mono text-[15px] tracking-tight lg:flex"
          >
            {navLinks.map((link, i) => (
              <button
                key={link.label}
                type="button"
                onClick={() => onEnter(link.target)}
                style={{ transitionDelay: `${120 + i * 55}ms` }}
                className={`inline-flex items-center gap-2 transition-all duration-500 hover:text-crimson ${
                  entered ? "translate-y-0 opacity-100" : "translate-y-2 opacity-0"
                }`}
              >
                <span>{link.label}</span>
                {link.chevron ? <ChevronIcon className="h-[7px] w-[11px] opacity-80" /> : null}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => onEnter("vault")}
              className={`group hidden h-[52px] items-center gap-3 bg-crimson px-6 font-display text-[17px] font-medium tracking-[-0.03em] text-white transition-all duration-500 hover:bg-crimson-dark lg:inline-flex ${
                entered ? "[clip-path:inset(0_0%_0_0)]" : "[clip-path:inset(0_100%_0_0)]"
              }`}
              style={{ transitionDelay: "260ms" }}
            >
              <span>Enter console</span>
              <ArrowIcon className="h-4 w-5 transition-transform duration-200 group-hover:translate-x-1" />
            </button>

            <button
              type="button"
              onClick={() => setMenuOpen((v) => !v)}
              aria-label={menuOpen ? "Close menu" : "Open menu"}
              aria-expanded={menuOpen}
              className="relative z-40 h-10 w-10 lg:hidden"
            >
              <span
                className={`absolute left-[18%] h-[2.2px] w-[64%] bg-white transition-all duration-300 ${
                  menuOpen ? "top-1/2 rotate-45" : "top-[30%]"
                }`}
              />
              <span
                className={`absolute left-[18%] top-1/2 h-[2.2px] w-[64%] bg-white transition-opacity duration-200 ${
                  menuOpen ? "opacity-0" : "opacity-100"
                }`}
              />
              <span
                className={`absolute left-[18%] h-[2.2px] bg-white transition-all duration-300 ${
                  menuOpen ? "top-1/2 w-[64%] -rotate-45" : "top-[70%] w-[32%]"
                }`}
              />
            </button>
          </div>
        </header>

        {/* Main Brutalist Editorial Hero */}
        <section className="my-auto py-16 md:py-20">
          <p
            style={{ transitionDelay: "180ms" }}
            className={`mb-5 font-mono text-[11px] uppercase tracking-[0.22em] transition-all duration-500 ${
              entered ? "translate-y-0 opacity-100" : "translate-y-2 opacity-0"
            }`}
          >
            <ShinyText>
              <DecryptedText
                text="NIST IR 8547 / FIPS 203 & 204 / RFC 9180 HPKE"
                speed={28}
                maxIterations={14}
              />
            </ShinyText>
          </p>

          <h1 className="font-display text-[44px] font-bold leading-[1.04] tracking-[-0.038em] text-white sm:text-[62px] lg:text-[74px]">
            <span className="block overflow-hidden pb-1">
              <span
                style={{ transitionDelay: "280ms" }}
                className={`block transition-transform duration-[900ms] ease-[cubic-bezier(.22,.85,.24,1)] ${
                  entered ? "translate-y-0" : "translate-y-[120%]"
                }`}
              >
                Quantum security
              </span>
            </span>
            <span className="block overflow-hidden pb-2">
              <span
                style={{ transitionDelay: "380ms" }}
                className={`block transition-transform duration-[900ms] ease-[cubic-bezier(.22,.85,.24,1)] ${
                  entered ? "translate-y-0" : "translate-y-[120%]"
                }`}
              >
                built into every layer
              </span>
            </span>
          </h1>

          <p
            style={{ transitionDelay: "580ms" }}
            className={`mt-6 max-w-xl font-mono text-[15px] leading-[1.55] tracking-[-0.02em] text-[#e6e6e6] transition-all duration-700 md:text-[18px] ${
              entered ? "translate-y-0 opacity-100" : "translate-y-3 opacity-0"
            }`}
          >
            Engineered for hot-swappable tokens, client-side E2EE,
            <br className="hidden sm:block" /> hybrid TLS, and verifiable crypto-agility under pressure.
          </p>

          <div className="mt-9 flex flex-wrap items-center gap-4">
            <Magnet padding={40} magnetStrength={4.5}>
              <button
                type="button"
                onClick={() => onEnter("overview")}
                style={{ transitionDelay: "720ms" }}
                className={`group inline-flex h-[56px] items-center gap-3 bg-crimson px-7 font-display text-[18px] font-medium tracking-[-0.03em] text-white transition-all duration-500 hover:bg-crimson-dark ${
                  entered ? "[clip-path:inset(0_0%_0_0)]" : "[clip-path:inset(0_100%_0_0)]"
                }`}
              >
                <span>Secure system</span>
                <ArrowIcon className="h-4 w-5 transition-transform duration-200 group-hover:translate-x-1" />
              </button>
            </Magnet>

            <button
              type="button"
              onClick={() => onEnter("scanner")}
              style={{ transitionDelay: "800ms" }}
              className={`inline-flex h-[56px] items-center border border-white/20 bg-black/40 px-6 font-mono text-[13px] tracking-tight text-white backdrop-blur-sm transition-all duration-500 hover:border-white/55 hover:bg-white/[0.05] ${
                entered ? "opacity-100" : "opacity-0"
              }`}
            >
              Run CBOM scan
            </button>
          </div>
        </section>

        {/* Bottom Stats Bar with vertical gradient rules (exact cyber-layer.html signature) */}
        <section className="flex flex-wrap items-start gap-x-8 gap-y-6 pb-4 sm:gap-x-12 md:gap-x-16">
          <div
            style={{ transitionDelay: "880ms" }}
            className={`transition-all duration-700 ${
              entered ? "translate-y-0 opacity-100" : "translate-y-3 opacity-0"
            }`}
          >
            <div className="font-mono text-[28px] font-medium leading-none tracking-tight text-white tabular-nums md:text-[34px]">
              <DecryptedText
                text={readinessScore !== null ? `${readinessScore}/100` : "V1"}
                speed={35}
                maxIterations={10}
              />
            </div>
            <div className="mt-2 font-display text-[16px] tracking-[-0.02em] text-[#949494] md:text-[20px]">
              {readinessScore !== null ? "Readiness" : "X-Wing + ML-DSA-65"}
            </div>
          </div>

          <div
            aria-hidden="true"
            style={{ transitionDelay: "920ms" }}
            className={`h-[72px] w-[1.5px] origin-top bg-gradient-to-b from-white/[0.08] via-white/[0.24] to-white/[0.08] transition-transform duration-700 ${
              entered ? "scale-y-100" : "scale-y-0"
            }`}
          />

          <div
            style={{ transitionDelay: "960ms" }}
            className={`transition-all duration-700 ${
              entered ? "translate-y-0 opacity-100" : "translate-y-3 opacity-0"
            }`}
          >
            <div className="font-mono text-[28px] font-medium leading-none tracking-tight text-white tabular-nums md:text-[34px]">
              {tokenMode === "ML-DSA-65" ? "PQ" : tokenMode}
            </div>
            <div className="mt-2 font-display text-[16px] tracking-[-0.02em] text-[#949494] md:text-[20px]">
              Token Plane
            </div>
          </div>

          <div
            aria-hidden="true"
            style={{ transitionDelay: "1000ms" }}
            className={`h-[72px] w-[1.5px] origin-top bg-gradient-to-b from-white/[0.08] via-white/[0.24] to-white/[0.08] transition-transform duration-700 ${
              entered ? "scale-y-100" : "scale-y-0"
            }`}
          />

          <div
            style={{ transitionDelay: "1040ms" }}
            className={`transition-all duration-700 ${
              entered ? "translate-y-0 opacity-100" : "translate-y-3 opacity-0"
            }`}
          >
            <div className="font-mono text-[28px] font-medium leading-none tracking-tight text-white tabular-nums md:text-[34px]">
              {legacyCount > 0 ? `${legacyCount}` : "0.24ms"}
            </div>
            <div className="mt-2 font-display text-[16px] tracking-[-0.02em] text-[#949494] md:text-[20px]">
              {legacyCount > 0 ? "Legacy C1 files" : "ML-DSA verify p95"}
            </div>
          </div>
        </section>
      </div>

      {/* Fullscreen Mobile Drawer matching cyber-layer.html */}
      <div
        className={`fixed inset-0 z-30 flex flex-col overflow-auto bg-black px-6 pb-8 pt-24 transition-all duration-300 lg:hidden ${
          menuOpen ? "visible opacity-100" : "invisible opacity-0"
        }`}
      >
        <div
          className={`fixed left-0 right-0 top-0 h-[2px] origin-left bg-crimson transition-transform duration-500 ${
            menuOpen ? "scale-x-100" : "scale-x-0"
          }`}
        />
        <div className="mb-5 font-mono text-[11px] uppercase tracking-[0.22em] text-[#949494]">
          Navigation
        </div>
        {navLinks.map((link) => (
          <button
            key={link.label}
            type="button"
            onClick={() => {
              setMenuOpen(false);
              onEnter(link.target);
            }}
            className="flex w-full items-center justify-between border-b border-white/[0.12] py-4 text-left font-display text-[30px] font-bold tracking-[-0.02em] text-white transition-colors hover:text-crimson"
          >
            <span>{link.label}</span>
            <ArrowIcon className="h-4 w-5 opacity-60" />
          </button>
        ))}
        <div className="mt-auto pt-8">
          <button
            type="button"
            onClick={() => {
              setMenuOpen(false);
              onEnter("overview");
            }}
            className="group flex h-14 w-full items-center justify-center gap-3 bg-crimson font-display text-[18px] font-medium text-white transition-colors hover:bg-crimson-dark"
          >
            <span>Secure system</span>
            <ArrowIcon className="h-4 w-5 transition-transform duration-200 group-hover:translate-x-1" />
          </button>
          <p className="mt-4 text-center font-mono text-[11px] text-[#949494]">
            X25519MLKEM768 &nbsp;/&nbsp; ML-DSA-65 &nbsp;/&nbsp; CycloneDX 1.7
          </p>
        </div>
      </div>
    </div>
  );
}
