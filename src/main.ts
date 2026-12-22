import './style.css';
import { mountApp } from './app';
import { mountNonceLatticeChallenge } from './student-challenge';

function bindThemeToggle(): void {
	const button = document.querySelector<HTMLButtonElement>('[data-theme-toggle]');
	if (!button) return;
	button.addEventListener('click', () => {
		const current = document.documentElement.getAttribute('data-theme') ?? 'dark';
		const next = current === 'dark' ? 'light' : 'dark';
		document.documentElement.setAttribute('data-theme', next);
		localStorage.setItem('theme', next);
	});
}

const CHALLENGE_LINKS = ['#challenge', '#student-adversary', '#attack-challenge'];
const isChallengeLink = (): boolean => CHALLENGE_LINKS.includes(location.hash) || location.hash.startsWith('#share=');

/**
 * The analysis above the Challenge runs in a worker and finishes after the page has loaded. Then the
 * page above the panel grows. A visitor who came by a Challenge link, and who has not scrolled,
 * typed or clicked since, stays at the panel.
 */
function keepChallengeInView(panel: HTMLElement, above: HTMLElement): void {
	let following = isChallengeLink();
	const stop = (): void => { following = false; };
	for (const type of ['wheel', 'touchmove', 'keydown', 'pointerdown'] as const) {
		window.addEventListener(type, stop, { capture: true, passive: true });
	}
	window.addEventListener('hashchange', () => { following = isChallengeLink(); });
	new ResizeObserver(() => {
		if (following) panel.scrollIntoView({ block: 'start' });
	}).observe(above);
}

bindThemeToggle();
const app = document.querySelector<HTMLDivElement>('#app');
mountApp(app);

const challenge = document.getElementById('challenge');
if (challenge && app) {
	mountNonceLatticeChallenge(challenge);
	keepChallengeInView(challenge, app);

	// Earlier Challenge links in the Crypto Lab catalog used these two names.
	const openOldLinks = (): void => {
		if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
		history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
		challenge.scrollIntoView({ block: 'start' });
	};
	openOldLinks();
	window.addEventListener('hashchange', openOldLinks);
}
