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
  const observer = new IntersectionObserver((entries) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    observer.disconnect();
    void load();
  }, { rootMargin: '600px' });
  // An observer reports only changes, so a reader who jumps past the Challenge (find in page, or a reload
  // that keeps the place) never brings it near the screen. Watching what follows it loads the panel for them too.
  for (let block: Element | null = section; block; block = block.nextElementSibling) observer.observe(block);
}
