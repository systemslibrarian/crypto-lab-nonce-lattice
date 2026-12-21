import { URL } from 'node:url';
import process from 'node:process';
import console from 'node:console';
import { readFileSync, writeFileSync } from 'node:fs';

const records = JSON.parse(readFileSync(new URL('../src/reading.json', import.meta.url), 'utf8'));
const escape = (text) => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const citation = (record) => {
  if (!record.citation?.trim() || /^\s*\./.test(record.citation)) throw new Error(`Missing author byline: ${record.doi}`);
  return record.citation;
};
const reference = (r) => {
  if (r.doi) return { url: `https://doi.org/${r.doi}`, label: `doi:${r.doi}` };
  if (!r.officialSource?.startsWith('https://') || !r.noDoiReason) throw new Error(`Missing official source metadata: ${r.label}`);
  return { url: r.officialSource, label: r.linkLabel };
};
const markdown = records.map((r) => {
  const link = reference(r);
  return `- **${r.label}.** ${citation(r)} [${link.label}](${link.url}). ${r.note}`;
}).join('\n');
const items = records.map((r) => {
  const link = reference(r);
  return `      <li><strong>${escape(r.label)}.</strong> ${escape(citation(r))} <a href="${escape(link.url)}" target="_blank" rel="noopener noreferrer">${escape(link.label)}</a>. ${escape(r.note)}</li>`;
}).join('\n');
const html = `<section id="further-reading" aria-labelledby="further-reading-title">
    <h2 id="further-reading-title">Further reading</h2>
    <p>Background construction papers and specifications for the components used or compared in this lab.</p>
    <ul>
${items}
    </ul>
  </section>`;
const start = '<!-- BEGIN GENERATED FURTHER READING -->';
const end = '<!-- END GENERATED FURTHER READING -->';
for (const [name, content] of [["README.md", markdown], ['index.html', html]]) {
  const file = new URL('../' + name, import.meta.url);
  const before = readFileSync(file, 'utf8');
  if (before.split(start).length !== 2 || before.split(end).length !== 2 || before.indexOf(start) >= before.indexOf(end)) throw new Error(`Invalid reading markers in ${name}`);
  const after = before.slice(0, before.indexOf(start)) + `${start}\n\n${content}\n\n${end}` + before.slice(before.indexOf(end) + end.length);
  if (process.argv[2] === 'write') writeFileSync(file, after);
  else if (before !== after) throw new Error(`Reading is stale in ${name}; run npm run reading:write`);
}
console.log('Page and README reading lists match the source data.');
