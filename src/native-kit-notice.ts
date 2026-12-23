export function addNativeKitNotice(mounted: HTMLElement): void {
  const download = mounted.querySelector('#student-python-kit');
  if (!download) return;
  const notice = document.createElement('p');
  notice.id = 'student-native-kit-notice';
  notice.className = 'field-hint';
  notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
  download.before(notice);
  mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
    const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
    link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
  });
}
