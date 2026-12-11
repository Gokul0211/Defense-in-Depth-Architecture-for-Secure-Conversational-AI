/** Motion tokens (seconds, for GSAP). FRONTEND_REDESIGN_PLAN.md 3.6: no springs, no loops. */
export const dur = { press: 0.1, micro: 0.18, short: 0.24, base: 0.48, draw: 0.56, section: 0.64, long: 0.9, scene: 1.2 } as const;
export const ease = {
  out: "expo.out",        // ~ cubic-bezier(0.22, 1, 0.36, 1)
  inOut: "power3.inOut",  // ~ cubic-bezier(0.65, 0, 0.35, 1)
  draw: "power2.inOut",
} as const;
