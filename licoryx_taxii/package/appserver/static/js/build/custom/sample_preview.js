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
 *         &api_root=&collection=&types=&limit=
 * (list_storage_passwords required; a single page; nothing is indexed and
 * the checkpoint is not touched) and shows a compact table with expandable
 * raw JSON.  Plain DOM only: every server value is written with textContent.
 */

const APP = 'licoryx_taxii';
const ENDPOINT = 'licoryx_taxii_sample';
const LIMITS = [5, 10, 25, 50, 100];
const DEFAULT_LIMIT = 10;
const REQUEST_TIMEOUT_MS = 60000;
const STATE_TIMEOUT_MS = 3000;
const ERROR_COLOR = '#d6563c';
const FORM_FIELDS = ['url', 'account', 'taxii_version', 'use_proxy', 'api_root',
    'collection', 'object_types'];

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

class SamplePreview {
    constructor(globalConfig, el, data, setValue, util) {
        this.globalConfig = globalConfig;
        this.el = el;
        this.data = data || {};
        this.setValue = setValue;
        this.util = util;
        this.busy = false;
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
        const box = make('div', { width: '100%' });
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
        bar.appendChild(note);

        const status = make('div', { marginTop: '6px', fontSize: '12px' });
        status.setAttribute('data-test', 'taxii2-sample-status');
        status.setAttribute('role', 'status');
        const results = make('div', { marginTop: '6px' });
        results.setAttribute('data-test', 'taxii2-sample-results');

        box.appendChild(bar);
        box.appendChild(status);
        box.appendChild(results);
        root.appendChild(box);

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
        this.results.textContent = '';
        if (!count) {
            this.results.appendChild(make('div', { opacity: '0.8' },
                'The collection returned no objects for this request.'));
            return;
        }
        this.results.appendChild(this.table(objects));
    }

    table(objects) {
        const wrap = make('div', {
            maxHeight: '420px', overflow: 'auto', border: '1px solid rgba(128,128,128,0.4)',
            borderRadius: '4px',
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
