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
const stripLinks = (): HTMLAnchorElement[] =>
	Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item'));

/** What a link to this page names: the Challenge, under any of its names, or an exhibit of the strip. */
function linkedTarget(): HTMLElement | null {
	if (isChallengeLink()) return document.getElementById('challenge');
	const named = stripLinks().some((link) => link.getAttribute('href') === location.hash);
	return named ? document.getElementById(location.hash.slice(1)) : null;
}

/**
 * The analysis runs in a worker and finishes after the page has loaded. Then the page re-renders and
 * the exhibits grow. A visitor who came by a link to the Challenge or to an exhibit of the strip, and
 * who has not scrolled, typed or clicked since, stays at it.
 */
function keepLinkedTargetInView(above: HTMLElement): void {
	let following = linkedTarget() !== null;
	const stop = (): void => { following = false; };
	for (const type of ['wheel', 'touchmove', 'keydown', 'pointerdown'] as const) {
		window.addEventListener(type, stop, { capture: true, passive: true });
	}
	window.addEventListener('hashchange', () => { following = linkedTarget() !== null; });
	new ResizeObserver(() => {
		if (following) linkedTarget()?.scrollIntoView({ block: 'start' });
	}).observe(above);
}

/** Underline the strip's cell of the exhibit being read: the last one whose top has passed just under the top bar. */
function markCurrentExhibit(): void {
	const links = stripLinks();
	const bar = document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0;
	const line = bar + Math.min(window.innerHeight * 0.3, 240);
	let current: HTMLAnchorElement | null = null;
	for (const link of links) {
		const target = document.getElementById(link.hash.slice(1));
		if (target && target.getClientRects().length > 0 && target.getBoundingClientRect().top <= line) current = link;
	}
	for (const link of links) {
		if (link === current) link.setAttribute('aria-current', 'true');
		else link.removeAttribute('aria-current');
	}
}

let markQueued = false;
const queueMark = (): void => {
	if (markQueued) return;
	markQueued = true;
	requestAnimationFrame(() => { markQueued = false; markCurrentExhibit(); });
};
window.addEventListener('scroll', queueMark, { passive: true });
window.addEventListener('resize', queueMark);

bindThemeToggle();
const app = document.querySelector<HTMLDivElement>('#app');
// The page is drawn again after every run; each drawing gets its current cell back.
mountApp(app, queueMark);

const challenge = document.getElementById('challenge');
if (challenge && app) {
	mountNonceLatticeChallenge(challenge);
	keepLinkedTargetInView(app);

	// Earlier Challenge links in the Crypto Lab catalog used these two names.
	const openOldLinks = (): void => {
		if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
		history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
		challenge.scrollIntoView({ block: 'start' });
	};
	openOldLinks();
	window.addEventListener('hashchange', openOldLinks);
}
