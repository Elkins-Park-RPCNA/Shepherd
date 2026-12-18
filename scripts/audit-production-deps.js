#!/usr/bin/env node
// Fails on any production-dependency advisory of moderate severity or higher,
// except the advisories listed in EXCEPTIONS until their review date.
const { spawnSync } = require('child_process');

const EXCEPTIONS = [
    {
        id: 'GHSA-m4ch-4m5f-2gp6',
        package: 'bootbox',
        reviewBy: '2027-06-30',
        reason:
            'bootbox renders message and title as HTML by design and has no patched release. ' +
            'Every call site passes fixed text or escapes its input (escapeHtml, i18next interpolation).',
    },
];

const SEVERITIES = ['info', 'low', 'moderate', 'high', 'critical'];
const THRESHOLD = SEVERITIES.indexOf('moderate');

function advisoryId(url) {
    return (String(url).match(/GHSA(-[0-9a-z]{4}){3}/) || [''])[0];
}

function collectAdvisories(report) {
    const found = new Map();
    for (const vulnerability of Object.values(report.vulnerabilities || {})) {
        for (const via of vulnerability.via || []) {
            if (typeof via !== 'object' || SEVERITIES.indexOf(via.severity) < THRESHOLD) continue;
            const id = advisoryId(via.url) || String(via.url);
            found.set(`${via.name}|${id}`, { id, package: via.name, severity: via.severity, title: via.title, url: via.url });
        }
    }
    return [...found.values()];
}

function evaluate(report, today) {
    const advisories = collectAdvisories(report);
    const isExcepted = (advisory) =>
        EXCEPTIONS.some((e) => e.id === advisory.id && e.package === advisory.package && today <= e.reviewBy);
    return {
        failing: advisories.filter((a) => !isExcepted(a)),
        excepted: advisories.filter(isExcepted),
        unused: EXCEPTIONS.filter((e) => !advisories.some((a) => a.id === e.id && a.package === e.package)),
    };
}

function main() {
    const audit = spawnSync('npm', ['audit', '--omit=dev', '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    let report;
    try {
        report = JSON.parse(audit.stdout);
    } catch {
        console.error(`npm audit returned no JSON report (exit ${audit.status}).\n${audit.stderr || ''}`);
        process.exit(2);
    }
    if (report.error || !report.vulnerabilities) {
        console.error(`npm audit failed: ${JSON.stringify(report.error || report)}`);
        process.exit(2);
    }

    const { failing, excepted, unused } = evaluate(report, new Date().toISOString().slice(0, 10));

    for (const a of excepted) {
        const e = EXCEPTIONS.find((x) => x.id === a.id && x.package === a.package);
        console.log(`Excepted until ${e.reviewBy}: ${a.package} ${a.id} (${a.severity}). ${e.reason}`);
    }
    for (const a of failing) {
        const expired = EXCEPTIONS.find((e) => e.id === a.id && e.package === a.package);
        console.error(`${a.package} ${a.id} (${a.severity}): ${a.title} ${a.url}${expired ? ` (exception expired ${expired.reviewBy}: review it)` : ''}`);
    }
    for (const e of unused) {
        console.error(`Exception ${e.package} ${e.id} matches no reported advisory: remove it from scripts/audit-production-deps.js.`);
    }

    if (failing.length || unused.length) process.exit(1);
    console.log(`Production dependencies pass the audit (${excepted.length} documented exception(s)).`);
}

main();
