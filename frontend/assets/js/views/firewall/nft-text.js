/**
 * MADMIN - firewall configuration as nft-style text, and a line diff of two
 * of them.
 *
 * The rule editor previews a rule in nft syntax (table inet madmin); the
 * versions panel shows a configuration version the same way, one line per
 * rule, object, group, forward group and IP pool, and diffs two versions
 * line by line (GitHub style). The text is for reading, not for `nft -f`:
 * objects and groups are named «like this», as in the editor.
 */

/** nft form of an interface match (iptables-style "eth+" = prefix). */
export const nftIface = (v) => `"${v.endsWith('+') ? v.slice(0, -1) + '*' : v}"`;

/** nft form of a port spec ("80", "1000:2000", "22,80"). */
export function nftPorts(port) {
    const parts = String(port).split(',').map(p => p.trim().replace(':', '-')).filter(Boolean);
    return parts.length > 1 ? `{ ${parts.join(', ')} }` : parts[0];
}

/** nft form of an iptables-style rate ("10/min" → "10/minute"). */
export function nftRate(rate) {
    const [n, unit = 'second'] = String(rate).split('/');
    const units = { s: 'second', sec: 'second', second: 'second', m: 'minute', min: 'minute', minute: 'minute',
                    h: 'hour', hour: 'hour', d: 'day', day: 'day' };
    return `${n}/${units[unit] || unit}`;
}

const quoted = (names) => `@«${names.join('», «')}»`;

function addrMatch(rule, dir, flag) {
    const refs = rule[`${dir}_refs`] || [];
    if (refs.length) return ` ip ${flag} ${quoted(refs.map(r => r.name))}`;
    const literal = rule[dir];
    return literal ? ` ip ${flag} ${literal}` : '';
}

function natTarget(rule) {
    if (rule.nat_pool) return ` snat ip to «${rule.nat_pool}»`;
    return rule.to_source ? ` snat ip to ${rule.to_source}` : ' masquerade';
}

/**
 * One rule of a version's state (the backup export: references by name) as
 * nft lines: the rule, and for a policy with NAT its postrouting companion.
 */
export function ruleLines(rule) {
    const chain = String(rule.chain || 'INPUT').toLowerCase();
    const action = rule.action || 'ACCEPT';
    let cmd = `add rule inet madmin ${chain}`;
    if (rule.in_interface) cmd += ` iifname ${nftIface(rule.in_interface)}`;
    if (rule.out_interface) cmd += ` oifname ${nftIface(rule.out_interface)}`;
    cmd += addrMatch(rule, 'source', 'saddr');
    cmd += addrMatch(rule, 'destination', 'daddr');
    const proto = rule.protocol;
    if (rule.port && (proto === 'tcp' || proto === 'udp')) cmd += ` ${proto} dport ${nftPorts(rule.port)}`;
    else if (proto && proto !== 'all') cmd += ` meta l4proto ${proto}`;
    if (rule.state) cmd += ` ct state ${String(rule.state).toLowerCase()}`;
    if (rule.limit_rate) {
        cmd += ` limit rate ${nftRate(rule.limit_rate)}`;
        if (rule.limit_burst) cmd += ` burst ${rule.limit_burst} packets`;
    }

    if (action === 'DNAT') {
        const port = rule.to_destination_port ? `:${rule.to_destination_port}` : '';
        cmd += rule.to_destination_object
            ? ` dnat ip to «${rule.to_destination_object}»${port}`
            : ` dnat ip to ${rule.to_destination || '?'}`;
        if (rule.hairpin) cmd += ' (hairpin)';
    } else if (action === 'SNAT') {
        cmd += natTarget(rule);
    } else if (action === 'MASQUERADE') {
        cmd += ` masquerade${rule.to_ports ? ` to :${rule.to_ports}` : ''}`;
    } else if (action === 'REDIRECT') {
        cmd += ` redirect${rule.to_ports ? ` to :${rule.to_ports}` : ''}`;
    } else if (action === 'LOG') {
        cmd += rule.log_prefix ? ` log prefix "${rule.log_prefix}"` : ' log';
        if (rule.log_level) cmd += ` level ${rule.log_level === 'warning' ? 'warn' : rule.log_level}`;
    } else if (action === 'REJECT') {
        cmd += ' reject';
        if (rule.reject_with === 'tcp-reset') cmd += ' with tcp reset';
        else if (rule.reject_with) {
            cmd += ` with icmp type ${rule.reject_with.replace(/^icmp-/, '').replace('proto-', 'prot-')}`;
        }
    } else {
        cmd += ` ${action.toLowerCase()}`;
    }
    if (rule.comment) cmd += ` comment "${rule.comment}"`;

    const lines = [cmd];
    if (rule.policy_nat && (rule.table_name || 'filter') === 'filter' && chain === 'forward') {
        lines.push(`  ↳ postrouting${rule.out_interface ? ` oifname ${nftIface(rule.out_interface)}` : ''}`
            + ` (ct mark della policy)${natTarget(rule)}`);
    }
    // Kept in the configuration, not loaded
    return rule.enabled === false ? lines.map(l => `# disattivata: ${l}`) : lines;
}

function objectLine(o) {
    const line = `set «${o.name}» { ${o.value} }  # ${o.type}${o.description ? ` · ${o.description}` : ''}`;
    return o.enabled === false ? `# disattivato: ${line}` : line;
}

function groupLine(g) {
    const members = (g.members || []).map(m => `@«${m.name}»`).join(', ');
    const line = `set «${g.name}» { ${members} }  # gruppo${g.description ? ` · ${g.description}` : ''}`;
    return g.enabled === false ? `# disattivato: ${line}` : line;
}

function poolLine(p) {
    return `pool «${p.name}» ${p.type} ${p.value}${p.arp_reply ? ' arp-reply' : ''}`
        + `${p.description ? `  # ${p.description}` : ''}`;
}

/**
 * The firewall part of a version's state as lines, grouped under headers
 * (`# ...`) in a stable order, so that two versions diff line by line.
 */
export function stateLines(state) {
    const fw = state?.firewall || {};
    const out = [];
    const block = (title, lines) => {
        if (!lines.length) return;
        out.push({ text: `# ${title}`, header: true });
        lines.forEach(text => out.push({ text }));
    };

    // Rules per table/chain, in evaluation order
    const byChain = new Map();
    for (const r of fw.rules || []) {
        const key = `${r.table_name || 'filter'} ${String(r.chain || '').toLowerCase()}`;
        if (!byChain.has(key)) byChain.set(key, []);
        byChain.get(key).push(r);
    }
    const chainOrder = ['filter input', 'filter forward', 'nat prerouting', 'nat postrouting'];
    const keys = [...byChain.keys()].sort((a, b) => {
        const ia = chainOrder.indexOf(a), ib = chainOrder.indexOf(b);
        return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    for (const key of keys) {
        const rules = byChain.get(key).slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
        block(`regole ${key}`, rules.flatMap(ruleLines));
    }
    block('gruppi forward (ordine di valutazione)', (fw.sections || []).map((s, i) =>
        `${i + 1}. ${s.in_interface || '*'} → ${s.out_interface || '*'}`));
    block('oggetti indirizzo', (fw.objects || []).map(objectLine));
    block('gruppi di indirizzi', (fw.groups || []).map(groupLine));
    block('IP pool', (fw.nat_pools || []).map(poolLine));
    return out;
}

/**
 * Line diff (longest common subsequence) of two line lists: entries
 * {type: ' '|'-'|'+', text, header, oldNo, newNo}.
 */
export function diffLines(oldLines, newLines) {
    const a = oldLines, b = newLines;
    const n = a.length, m = b.length;
    // lcs[i][j] = LCS length of a[i:] and b[j:]
    const lcs = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
        for (let j = m - 1; j >= 0; j--) {
            lcs[i][j] = a[i].text === b[j].text ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
        }
    }
    const out = [];
    let i = 0, j = 0;
    while (i < n || j < m) {
        if (i < n && j < m && a[i].text === b[j].text) {
            out.push({ type: ' ', text: a[i].text, header: a[i].header, oldNo: i + 1, newNo: j + 1 });
            i++; j++;
        } else if (j < m && (i >= n || lcs[i][j + 1] >= lcs[i + 1][j])) {
            out.push({ type: '+', text: b[j].text, header: b[j].header, newNo: j + 1 });
            j++;
        } else {
            out.push({ type: '-', text: a[i].text, header: a[i].header, oldNo: i + 1 });
            i++;
        }
    }
    return out;
}

/**
 * Hunks of a diff: changed lines with `context` unchanged lines around them.
 * Each hunk carries the line ranges and, as its title, the section header
 * it starts in (the `@@ ... @@ title` line of a GitHub diff).
 */
export function hunks(diff, context = 3) {
    const keep = new Array(diff.length).fill(false);
    diff.forEach((d, k) => {
        if (d.type === ' ') return;
        for (let x = Math.max(0, k - context); x <= Math.min(diff.length - 1, k + context); x++) keep[x] = true;
    });
    const out = [];
    let current = null;
    let header = '';
    diff.forEach((d, k) => {
        if (d.header && d.type !== '-') header = d.text;
        if (!keep[k]) { current = null; return; }
        if (!current) {
            current = { title: d.header ? '' : header, lines: [] };
            out.push(current);
        }
        current.lines.push(d);
    });
    for (const h of out) {
        const olds = h.lines.filter(d => d.oldNo), news = h.lines.filter(d => d.newNo);
        h.oldStart = olds.length ? olds[0].oldNo : 0;
        h.oldCount = olds.length;
        h.newStart = news.length ? news[0].newNo : 0;
        h.newCount = news.length;
    }
    return out;
}
