// The Challenge at the end of the page: its link names, and loading its panel.
//
// The panel and its editor arrive in their own chunk, so the first paint stays as small as
// before (see scripts/bundle-budget.mjs). They are fetched when the section comes near the
// screen, or at once for a Challenge link.

/** #challenge, its two older names in the Crypto Lab catalog, and links that carry a program. */
export const isChallengeLink = (): boolean =>
  /^#((attack-)?challenge$|student-adversary$|share=)/.test(location.hash);

export function watchChallenge(section: HTMLElement): void {
  const load = (): Promise<void> => import('./student-challenge.ts').then(
    (panel) => panel.openChallenge(section),
    () => { (section.firstElementChild as HTMLElement).hidden = false; }, // the alert in index.html
  );
  const follow = (): void => { if (isChallengeLink()) void load(); };
  follow();
  addEventListener('hashchange', follow);
  new IntersectionObserver((entries, observer) => {
    if (!entries.at(-1)?.isIntersecting) return;
    observer.disconnect();
    void load();
  }, { rootMargin: '600px' }).observe(section);
}
