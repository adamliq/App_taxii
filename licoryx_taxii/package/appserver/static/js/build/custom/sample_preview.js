/*
 * "Get sample" control of the TAXII 2 Feed form (UCC custom control,
 * globalConfig.json: pages.inputs.services[taxii2_feed].entity
 * {"type": "custom", "field": "sample_preview",
 *  "options": {"type": "external", "src": "sample_preview"}}).
 *
 * UCC 6.6 creates it as
 *     new SamplePreview(globalConfig, el, data, setValue, util)
 * and calls render() once.  `data` ({value, mode, serviceName}) is a
 * snapshot taken when the form opens, so the current form values are read
 * on click through `util.setState(updater)`: UCC passes the form's whole
 * state to the updater (state.data[field].value); the updater returns null
 * so React does not re-render or change anything.
 *
 * The control never calls setValue (the field has no value) and the feed
 * REST handler also drops "sample_preview" from the payload, so nothing of
 * it reaches inputs.conf.
 *
 * On "Get sample" it calls the add-on's endpoint through Splunk Web:
 *     GET /<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_sample
 *         ?output_mode=json&count=0&url=&account=&taxii_version=&use_proxy=
 *         &api_root=&collection=&types=&limit=&format=both
 * (list_storage_passwords required; a single page; nothing is indexed and
 * the checkpoint is not touched) and shows a compact table with expandable
 * raw JSON.  Plain DOM only: every server value is written with textContent.
 *
 * A "Table | STIX" switch (ARIA tabs: click, Enter/Space, Left/Right/Home/End)
 * shows the same objects as formatted STIX: the pretty-printed STIX bundle
 * the endpoint builds from the objects as received (summary field "bundle",
 * not enriched), with light JSON highlighting (spans + textContent only),
 * "Copy" and "Download .json".  The bundle is requested in the same request
 * as the table (format=both): one TAXII request, and both views always show
 * the same objects (a second, lazy request could return different objects
 * and would contact the TAXII server again).
 */

const APP = 'licoryx_taxii';
const ENDPOINT = 'licoryx_taxii_sample';
const LIMITS = [5, 10, 25, 50, 100];
const DEFAULT_LIMIT = 10;
const REQUEST_TIMEOUT_MS = 60000;
const STATE_TIMEOUT_MS = 3000;
const ERROR_COLOR = '#d6563c';
// Bundles larger than this are shown as plain text (no highlighting spans).
const MAX_HIGHLIGHT_CHARS = 400000;
// Mid-tone accents, readable on light and dark backgrounds; keys and
// punctuation use the inherited text colour.
const JSON_COLORS = {
    string: '#3f9a5d', number: '#c0761b', literal: '#8f6fd6',
};
const JSON_TOKEN_RE = /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b/g;
const FORM_FIELDS = ['url', 'account', 'taxii_version', 'use_proxy', 'api_root',
    'collection', 'object_types', 'name'];

function make(tag, style, text) {
    const node = document.createElement(tag);
    if (style) {
        Object.keys(style).forEach((key) => {
            node.style[key] = style[key];
        });
    }
    if (text !== undefined && text !== null) {
        node.textContent = String(text);
    }
    return node;
}

function str(value) {
    if (value === undefined || value === null) {
        return '';
    }
    if (Array.isArray(value)) {
        return value.length ? str(value[0]) : '';
    }
    return String(value);
}

function isTrue(value) {
    return ['1', 'true', 'yes', 't', 'y', 'on'].indexOf(str(value).trim().toLowerCase()) !== -1;
}

/* "/en-US" (or "/<root_endpoint>/en-US") from the current page URL. */
function webPrefix() {
    const path = (window.location && window.location.pathname) || '';
    const match = /^(.*?)\/app\//.exec(path);
    if (match) {
        return match[1];
    }
    const locale = /^\/[A-Za-z]{2}-[A-Za-z]{2}(?=\/|$)/.exec(path);
    return locale ? locale[0] : '/en-US';
}

/* Splunk Web CSRF token (cookie splunkweb_csrf_token_<port>), if any. */
function csrfToken() {
    const cookies = (document.cookie || '').split(';');
    const port = (window.location && window.location.port) || '';
    let fallback = '';
    for (let i = 0; i < cookies.length; i += 1) {
        const pair = cookies[i].trim();
        const eq = pair.indexOf('=');
        if (eq > 0) {
            const name = pair.slice(0, eq);
            if (name.indexOf('splunkweb_csrf_token_') === 0) {
                const value = decodeURIComponent(pair.slice(eq + 1));
                if (name === 'splunkweb_csrf_token_' + port) {
                    return value;
                }
                fallback = fallback || value;
            }
        }
    }
    return fallback;
}

/* splunkd error text without its "In handler '...':" decoration. */
function cleanMessage(text) {
    let msg = str(text).replace(/\s+/g, ' ').trim();
    msg = msg.replace(/^.*?In handler '[^']*':\s*/i, '');
    msg = msg.replace(/^Argument validation for object=\S+ failed\.?\s*/i, '');
    return msg;
}

function errorFromBody(status, body) {
    const messages = (body && body.messages) || [];
    const texts = messages
        .filter((m) => m && m.text && (!m.type || m.type === 'ERROR' || m.type === 'FATAL'))
        .map((m) => cleanMessage(m.text))
        .filter((t) => t);
    if (texts.length) {
        return texts.join(' ');
    }
    if (status === 401) {
        return 'Your Splunk session has expired. Reload the page and sign in again.';
    }
    if (status === 403) {
        return 'Getting a sample requires the list_storage_passwords capability. Ask an administrator.';
    }
    if (status === 404) {
        return 'The sample endpoint was not found. Restart Splunk after installing or upgrading the add-on.';
    }
    return 'The sample request failed (HTTP ' + status + ').';
}

/* Writes JSON `text` into `pre` with light highlighting: one span per
 * string / number / literal token (textContent only), plain text nodes for
 * the rest.  Large texts are written as plain text. */
function highlightJson(pre, text) {
    pre.textContent = '';
    if (text.length > MAX_HIGHLIGHT_CHARS || !document.createTextNode) {
        pre.textContent = text;
        return;
    }
    let last = 0;
    const plain = (end) => {
        if (end > last) {
            pre.appendChild(document.createTextNode(text.slice(last, end)));
        }
    };
    JSON_TOKEN_RE.lastIndex = 0;
    let match = JSON_TOKEN_RE.exec(text);
    while (match) {
        plain(match.index);
        let span;
        if (match[1] !== undefined && match[2] !== undefined) {
            span = make('span', { fontWeight: '600' }, match[1]); // key
            pre.appendChild(span);
            pre.appendChild(document.createTextNode(match[2]));
        } else {
            let kind = 'string';
            if (match[3] !== undefined) {
                kind = 'number';
            } else if (match[4] !== undefined) {
                kind = 'literal';
            }
            span = make('span', { color: JSON_COLORS[kind] }, match[0]);
            pre.appendChild(span);
        }
        last = match.index + match[0].length;
        match = JSON_TOKEN_RE.exec(text);
    }
    plain(text.length);
}

class SamplePreview {
    constructor(globalConfig, el, data, setValue, util) {
        this.globalConfig = globalConfig;
        this.el = el;
        this.data = data || {};
        this.setValue = setValue;
        this.util = util;
        this.busy = false;
        this.view = 'table';
        this.bundleText = '';
        this.fileBase = '';
        SamplePreview.counter = (SamplePreview.counter || 0) + 1;
        this.uid = 'taxii2-sample-' + SamplePreview.counter;
    }

    /* "Table | STIX" switch: ARIA tabs with a roving tabindex. */
    viewTabs() {
        const list = make('div', {
            display: 'inline-flex', border: '1px solid rgba(128,128,128,0.6)',
            borderRadius: '4px', overflow: 'hidden',
        });
        list.setAttribute('role', 'tablist');
        list.setAttribute('aria-label', 'Sample view');
        list.setAttribute('data-test', 'taxii2-sample-view');
        this.tabs = {};
        const views = [['table', 'Table'], ['stix', 'STIX']];
        views.forEach((pair, index) => {
            const tab = make('button', {
                padding: '2px 10px', border: 'none', cursor: 'pointer', font: 'inherit',
                color: 'inherit', background: 'transparent',
                borderLeft: index ? '1px solid rgba(128,128,128,0.6)' : 'none',
            }, pair[1]);
            tab.type = 'button';
            tab.id = this.uid + '-tab-' + pair[0];
            tab.setAttribute('role', 'tab');
            tab.setAttribute('aria-controls', this.uid + '-' + pair[0]);
            tab.setAttribute('data-test', 'taxii2-sample-view-' + pair[0]);
            tab.addEventListener('click', (event) => {
                event.preventDefault();
                event.stopPropagation();
                this.setView(pair[0]);
            });
            tab.addEventListener('keydown', (event) => {
                const keys = { ArrowLeft: -1, ArrowRight: 1, Home: 'first', End: 'last' };
                if (!(event.key in keys)) {
                    return;
                }
                event.preventDefault();
                event.stopPropagation();
                const move = keys[event.key];
                let next;
                if (move === 'first') {
                    next = 0;
                } else if (move === 'last') {
                    next = views.length - 1;
                } else {
                    next = (index + move + views.length) % views.length;
                }
                this.setView(views[next][0], true);
            });
            this.tabs[pair[0]] = tab;
            list.appendChild(tab);
        });
        this.markTabs();
        return list;
    }

    markTabs() {
        Object.keys(this.tabs).forEach((name) => {
            const tab = this.tabs[name];
            const selected = name === this.view;
            tab.setAttribute('aria-selected', selected ? 'true' : 'false');
            tab.tabIndex = selected ? 0 : -1;
            tab.style.fontWeight = selected ? '600' : '';
            tab.style.background = selected ? 'rgba(128,128,128,0.25)' : 'transparent';
        });
    }

    setView(view, focus) {
        this.view = view === 'stix' ? 'stix' : 'table';
        this.markTabs();
        if (this.panels) {
            this.panels.table.style.display = this.view === 'table' ? '' : 'none';
            this.panels.stix.style.display = this.view === 'stix' ? '' : 'none';
        }
        const tab = this.tabs[this.view];
        if (focus && tab && typeof tab.focus === 'function') {
            tab.focus();
        }
    }

    /* Current form values ({field: string}), read through UCC's setState. */
    readForm() {
        const util = this.util;
        return new Promise((resolve, reject) => {
            if (!util || typeof util.setState !== 'function') {
                reject(new Error('form state unavailable'));
                return;
            }
            let done = false;
            const timer = window.setTimeout(() => {
                if (!done) {
                    done = true;
                    reject(new Error('form state unavailable'));
                }
            }, STATE_TIMEOUT_MS);
            util.setState((prev) => {
                if (!done) {
                    done = true;
                    window.clearTimeout(timer);
                    const values = {};
                    const fields = (prev && prev.data) || {};
                    FORM_FIELDS.forEach((field) => {
                        const entry = fields[field];
                        values[field] = entry && entry.value !== undefined ? entry.value : null;
                    });
                    resolve(values);
                }
                return null; // no state change, no re-render
            });
        });
    }

    render() {
        const root = this.el;
        while (root.firstChild) {
            root.removeChild(root.firstChild);
        }
        // minWidth 0 + maxWidth 100%: long lines (the STIX <pre>, the table) must
        // scroll inside their own boxes, never widen the UCC form/modal.
        if (root.style) {
            root.style.minWidth = '0';
            root.style.maxWidth = '100%';
        }
        const box = make('div', { width: '100%', minWidth: '0', maxWidth: '100%' });
        box.setAttribute('data-test', 'taxii2-sample');

        const bar = make('div', {
            display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '8px',
        });
        const button = make('button', {
            padding: '4px 12px', borderRadius: '4px', cursor: 'pointer',
            border: '1px solid currentColor', background: 'transparent', color: 'inherit',
            font: 'inherit', fontWeight: '600',
        }, 'Get sample');
        button.type = 'button';
        button.setAttribute('data-test', 'taxii2-sample-button');

        const limitLabel = make('label', { display: 'inline-flex', alignItems: 'center', gap: '4px' });
        limitLabel.appendChild(make('span', null, 'Objects'));
        const limit = make('select', {
            font: 'inherit', color: 'inherit', background: 'transparent',
            border: '1px solid rgba(128,128,128,0.6)', borderRadius: '4px', padding: '2px 4px',
        });
        limit.setAttribute('data-test', 'taxii2-sample-limit');
        LIMITS.forEach((n) => {
            const option = make('option', null, String(n));
            option.value = String(n);
            if (n === DEFAULT_LIMIT) {
                option.selected = true;
            }
            limit.appendChild(option);
        });
        limitLabel.appendChild(limit);

        const note = make('span', { opacity: '0.7', fontSize: '12px' },
            'Read only: nothing is indexed and the feed checkpoint is not touched.');
        bar.appendChild(button);
        bar.appendChild(limitLabel);
        bar.appendChild(this.viewTabs());
        bar.appendChild(note);

        const status = make('div', { marginTop: '6px', fontSize: '12px' });
        status.setAttribute('data-test', 'taxii2-sample-status');
        status.setAttribute('role', 'status');
        const results = make('div', { marginTop: '6px' });
        results.setAttribute('data-test', 'taxii2-sample-results');
        results.setAttribute('role', 'tabpanel');
        results.id = this.uid + '-table';
        results.setAttribute('aria-labelledby', this.uid + '-tab-table');
        const stixPanel = make('div', { marginTop: '6px', display: 'none' });
        stixPanel.setAttribute('data-test', 'taxii2-sample-stix');
        stixPanel.setAttribute('role', 'tabpanel');
        stixPanel.id = this.uid + '-stix';
        stixPanel.setAttribute('aria-labelledby', this.uid + '-tab-stix');
        stixPanel.appendChild(make('div', { opacity: '0.8', fontSize: '12px' },
            'Click Get sample to see the sampled objects as a formatted STIX bundle.'));

        box.appendChild(bar);
        box.appendChild(status);
        box.appendChild(results);
        box.appendChild(stixPanel);
        root.appendChild(box);
        this.stixPanel = stixPanel;
        this.panels = { table: results, stix: stixPanel };

        this.button = button;
        this.limit = limit;
        this.status = status;
        this.results = results;
        button.addEventListener('click', (event) => {
            event.preventDefault();
            event.stopPropagation();
            this.run();
        });
        return this;
    }

    setStatus(text, isError) {
        this.status.textContent = text;
        this.status.style.color = isError ? ERROR_COLOR : '';
    }

    async run() {
        if (this.busy) {
            return;
        }
        this.busy = true;
        this.button.disabled = true;
        this.button.style.opacity = '0.6';
        this.results.textContent = '';
        this.stixPanel.textContent = '';
        this.bundleText = '';
        this.setStatus('Reading the form ...', false);
        try {
            let values;
            try {
                values = await this.readForm();
            } catch (e) {
                this.setStatus('Could not read the form values. Save the feed and use the '
                    + "'Sample' link on the Inputs page instead.", true);
                return;
            }
            const url = str(values.url).trim();
            const collection = str(values.collection).trim();
            if (!url || !collection) {
                this.setStatus('Enter the TAXII URL and choose a collection first.', true);
                return;
            }
            const params = new URLSearchParams();
            params.set('output_mode', 'json');
            params.set('count', '0');
            params.set('url', url);
            params.set('account', str(values.account).trim());
            params.set('taxii_version', str(values.taxii_version).trim() || 'auto');
            params.set('use_proxy', isTrue(values.use_proxy) ? '1' : '0');
            params.set('api_root', str(values.api_root).trim());
            params.set('collection', collection);
            params.set('types', str(values.object_types).trim());
            params.set('limit', this.limit.value || String(DEFAULT_LIMIT));
            params.set('format', 'both');
            this.fileBase = str(values.name).trim();
            this.setStatus('Getting a sample from the TAXII server ...', false);
            await this.request(params);
        } finally {
            this.busy = false;
            this.button.disabled = false;
            this.button.style.opacity = '';
        }
    }

    async request(params) {
        const endpoint = webPrefix() + '/splunkd/__raw/servicesNS/nobody/' + APP + '/'
            + ENDPOINT + '?' + params.toString();
        const headers = { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' };
        const token = csrfToken();
        if (token) {
            headers['X-Splunk-Form-Key'] = token;
        }
        const controller = typeof AbortController === 'function' ? new AbortController() : null;
        const timer = controller ? window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
            : null;
        let response;
        let body = null;
        try {
            response = await fetch(endpoint, {
                method: 'GET',
                credentials: 'same-origin',
                headers,
                signal: controller ? controller.signal : undefined,
            });
            try {
                body = await response.json();
            } catch (e) {
                body = null;
            }
        } catch (e) {
            const aborted = e && e.name === 'AbortError';
            this.setStatus(aborted ? 'The sample request timed out.'
                : 'Could not reach Splunk (' + str(e && e.message) + ').', true);
            return;
        } finally {
            if (timer) {
                window.clearTimeout(timer);
            }
        }
        if (!response.ok) {
            this.setStatus(errorFromBody(response.status, body), true);
            return;
        }
        this.show((body && body.entry) || []);
    }

    show(entries) {
        let summary = {};
        const objects = [];
        entries.forEach((entry) => {
            const content = (entry && entry.content) || {};
            if (str(content.kind) === 'summary') {
                summary = content;
            } else if (str(content.kind) === 'object') {
                objects.push(content);
            }
        });
        const parts = [];
        const count = objects.length;
        parts.push(count + (count === 1 ? ' object' : ' objects'));
        parts.push('more on server: ' + (isTrue(summary.more) ? 'yes' : 'no'));
        if (isTrue(summary.truncated)) {
            parts.push('response size limit reached (fewer objects shown; lower the limit)');
        }
        if (str(summary.taxii_version)) {
            parts.push('TAXII ' + str(summary.taxii_version));
        }
        if (str(summary.collection_title) || str(summary.collection_id)) {
            parts.push('collection ' + (str(summary.collection_title) || str(summary.collection_id)));
        }
        if (str(summary.date_added_first) || str(summary.date_added_last)) {
            parts.push('date added ' + str(summary.date_added_first) + ' \u2013 '
                + str(summary.date_added_last));
        }
        if (str(summary.types)) {
            parts.push('types ' + str(summary.types));
        }
        if (str(summary.elapsed_ms)) {
            parts.push(str(summary.elapsed_ms) + ' ms');
        }
        this.setStatus(parts.join(' \u00b7 '), false);
        this.showStix(summary);
        this.results.textContent = '';
        if (!count) {
            this.results.appendChild(make('div', { opacity: '0.8' },
                'The collection returned no objects for this request.'));
            return;
        }
        this.results.appendChild(this.table(objects));
    }

    /* File name: <feed or collection>_sample_stix.json (safe characters only). */
    fileName(summary) {
        const base = this.fileBase || str(summary.feed) || str(summary.collection_title)
            || str(summary.collection_id) || 'taxii';
        const safe = base.replace(/[^A-Za-z0-9_.-]+/g, '_').replace(/^[_.]+|_+$/g, '')
            .slice(0, 100);
        return (safe || 'taxii') + '_sample_stix.json';
    }

    showStix(summary) {
        const panel = this.stixPanel;
        panel.textContent = '';
        const text = str(summary.bundle);
        this.bundleText = text;
        if (!text) {
            panel.appendChild(make('div', { opacity: '0.8', fontSize: '12px' },
                'The server did not return a STIX bundle. Restart Splunk after upgrading the '
                + 'add-on.'));
            return;
        }
        const tools = make('div', {
            display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '8px',
            marginBottom: '4px', fontSize: '12px',
        });
        const small = {
            padding: '2px 10px', borderRadius: '4px', cursor: 'pointer',
            border: '1px solid rgba(128,128,128,0.6)', background: 'transparent',
            color: 'inherit', font: 'inherit',
        };
        const copy = make('button', small, 'Copy');
        copy.type = 'button';
        copy.setAttribute('data-test', 'taxii2-sample-copy');
        const download = make('button', small, 'Download .json');
        download.type = 'button';
        download.setAttribute('data-test', 'taxii2-sample-download');
        const count = str(summary.bundle_count) || '0';
        const info = make('span', { opacity: '0.75' }, 'STIX ' + (str(summary.bundle_spec_version)
            || '2.1') + ' bundle \u00b7 ' + count + (count === '1' ? ' object' : ' objects')
            + ' \u00b7 as received from the server (not enriched)');
        const feedback = make('span', { opacity: '0.85' });
        feedback.setAttribute('role', 'status');
        feedback.setAttribute('data-test', 'taxii2-sample-copy-status');
        tools.appendChild(copy);
        tools.appendChild(download);
        tools.appendChild(info);
        tools.appendChild(feedback);
        panel.appendChild(tools);
        if (isTrue(summary.bundle_truncated)) {
            const cut = make('div', { color: ERROR_COLOR, fontSize: '12px', marginBottom: '4px' },
                'Only the first ' + count + ' of ' + (str(summary.bundle_total) || '?')
                + ' objects are in the bundle: whole objects only, to stay under the response '
                + 'size limit. Lower the number of objects to see them all.');
            cut.setAttribute('data-test', 'taxii2-sample-bundle-truncated');
            panel.appendChild(cut);
        }
        const pre = make('pre', {
            margin: '0', maxHeight: '420px', overflow: 'auto', whiteSpace: 'pre',
            maxWidth: '100%', boxSizing: 'border-box',
            fontFamily: 'Menlo, Consolas, "Liberation Mono", monospace', fontSize: '11px',
            lineHeight: '1.45', background: 'rgba(128,128,128,0.12)', color: 'inherit',
            padding: '8px', borderRadius: '4px', border: '1px solid rgba(128,128,128,0.4)',
        });
        pre.setAttribute('data-test', 'taxii2-sample-bundle');
        pre.setAttribute('aria-label', 'STIX bundle (JSON)');
        pre.tabIndex = 0; // scrollable region reachable with the keyboard
        highlightJson(pre, text);
        panel.appendChild(pre);
        this.bundlePre = pre;

        copy.addEventListener('click', (event) => {
            event.preventDefault();
            event.stopPropagation();
            this.copyBundle(feedback);
        });
        download.addEventListener('click', (event) => {
            event.preventDefault();
            event.stopPropagation();
            this.downloadBundle(this.fileName(summary), feedback);
        });
    }

    /* Selects the bundle text (fallback when the clipboard API is unavailable). */
    selectBundle() {
        const pre = this.bundlePre;
        const sel = window.getSelection ? window.getSelection() : null;
        if (!pre || !sel || !document.createRange) {
            return false;
        }
        const range = document.createRange();
        range.selectNodeContents(pre);
        sel.removeAllRanges();
        sel.addRange(range);
        return true;
    }

    copyBundle(feedback) {
        const text = this.bundleText;
        const fallback = () => {
            const selected = this.selectBundle();
            feedback.textContent = selected
                ? 'Copying is not available here: the bundle is selected, press Ctrl+C (Cmd+C).'
                : 'Copying is not available here: select the text and copy it.';
        };
        const nav = window.navigator;
        if (nav && nav.clipboard && typeof nav.clipboard.writeText === 'function') {
            return nav.clipboard.writeText(text).then(() => {
                feedback.textContent = 'Copied to the clipboard.';
            }, fallback);
        }
        fallback();
        return Promise.resolve();
    }

    downloadBundle(name, feedback) {
        const URLs = window.URL;
        if (typeof window.Blob !== 'function' || !URLs || !URLs.createObjectURL) {
            feedback.textContent = 'Downloading is not available here: use Copy.';
            return;
        }
        const blob = new window.Blob([this.bundleText], { type: 'application/json' });
        const href = URLs.createObjectURL(blob);
        const link = make('a', { display: 'none' });
        link.href = href;
        link.download = name;
        link.setAttribute('data-test', 'taxii2-sample-download-link');
        (document.body || this.el).appendChild(link);
        link.click();
        link.parentNode.removeChild(link);
        window.setTimeout(() => URLs.revokeObjectURL(href), 10000);
        feedback.textContent = 'Downloaded ' + name + '.';
    }

    table(objects) {
        const wrap = make('div', {
            maxHeight: '420px', overflow: 'auto', border: '1px solid rgba(128,128,128,0.4)',
            borderRadius: '4px', maxWidth: '100%', boxSizing: 'border-box',
        });
        const table = make('table', {
            width: '100%', borderCollapse: 'collapse', fontSize: '12px', tableLayout: 'auto',
        });
        const cell = {
            padding: '4px 6px', borderBottom: '1px solid rgba(128,128,128,0.25)',
            textAlign: 'left', verticalAlign: 'top',
        };
        const wrapText = Object.assign({ overflowWrap: 'anywhere' }, cell);
        const head = make('tr');
        ['Type', 'Name', 'Modified', 'Observables', ''].forEach((label) => {
            head.appendChild(make('th', Object.assign({ fontWeight: '600', whiteSpace: 'nowrap' },
                cell), label));
        });
        const thead = make('thead');
        thead.appendChild(head);
        table.appendChild(thead);
        const tbody = make('tbody');
        objects.forEach((obj) => {
            const row = make('tr');
            row.appendChild(make('td', Object.assign({ whiteSpace: 'nowrap' }, cell), str(obj.type)));
            const name = make('td', Object.assign({ minWidth: '140px' }, wrapText),
                str(obj.stix_name) || str(obj.stix_id));
            name.title = str(obj.stix_id);
            row.appendChild(name);
            // "2024-01-01T00:00:00.000Z" wraps after the date.
            row.appendChild(make('td', Object.assign({ minWidth: '90px' }, wrapText),
                (str(obj.modified) || str(obj.created)).replace('T', ' ')));
            const obs = str(obj.observables) || str(obj.pattern);
            row.appendChild(make('td', Object.assign({ minWidth: '140px' }, wrapText),
                obs.length > 300 ? obs.slice(0, 297) + '...' : obs));
            const toggleCell = make('td', Object.assign({ whiteSpace: 'nowrap' }, cell));
            const toggle = make('button', {
                border: 'none', background: 'transparent', color: 'inherit', cursor: 'pointer',
                textDecoration: 'underline', font: 'inherit', padding: '0',
            }, 'JSON');
            toggle.type = 'button';
            toggle.setAttribute('aria-expanded', 'false');
            toggleCell.appendChild(toggle);
            row.appendChild(toggleCell);

            const rawRow = make('tr');
            rawRow.style.display = 'none';
            const rawCell = make('td', cell);
            rawCell.colSpan = 5;
            const pre = make('pre', {
                margin: '0', maxHeight: '300px', overflow: 'auto', whiteSpace: 'pre-wrap',
                wordBreak: 'break-all', fontSize: '11px', background: 'rgba(128,128,128,0.12)',
                padding: '6px', borderRadius: '3px',
            }, str(obj.raw));
            rawCell.appendChild(pre);
            rawRow.appendChild(rawCell);
            toggle.addEventListener('click', (event) => {
                event.preventDefault();
                event.stopPropagation();
                const open = rawRow.style.display === 'none';
                rawRow.style.display = open ? '' : 'none';
                toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
            tbody.appendChild(row);
            tbody.appendChild(rawRow);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }
}

export default SamplePreview;
