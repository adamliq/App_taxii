/*
 * UCC form hook of the "Credential" form (Configuration > Credentials;
 * globalConfig.json: pages.configuration.tabs[account].hook).
 *
 * Two fields decide which secret fields the form shows:
 *
 *  - "Authentication type" (auth_type): basic -> username + password,
 *    api_key -> header name + API key, bearer -> token, none -> nothing;
 *  - "Secret" (credential_source): local (default) -> the secret is entered
 *    here; splunk -> the secret is read from an existing Splunk credential
 *    chosen in "Existing Splunk credential" (splunk_credential), so the
 *    password / API key fields are hidden and the username becomes optional
 *    (blank = the username of the selected Splunk credential).
 *
 * Both fields carry modifyFieldsOnValue rules, and UCC applies them all, in
 * entity order, when the form opens.  On a change, however, UCC only applies
 * the rules of the field that changed, so choosing an auth type while
 * "Existing Splunk credential" is selected would show the password field
 * again (and switching back to "Stored in Licoryx TAXII" would not bring it
 * back).  This hook recomputes the visibility and "required" flag of every
 * dependent field from both values after each change of either.
 *
 * The server checks everything again on save (bin/taxii2_rh_account.py).
 */

const LOCAL = 'local';
const SPLUNK = 'splunk';
const DEPENDENT = ['username', 'password', 'api_key_header', 'api_key', 'splunk_credential'];

const USERNAME_HELP = {
    local: 'TAXII user name (TIF: taxii_username).',
    splunk: 'Optional. Leave blank to use the username of the selected Splunk credential, '
        + 'or enter the TAXII user name if it differs.',
};

function valueOf(state, field) {
    const entry = state && state.data && state.data[field];
    return entry && entry.value !== undefined ? entry.value : null;
}

/* Visibility and required flag of each dependent field. */
export function layout(source, authType) {
    const splunk = source === SPLUNK;
    const auth = authType || 'basic';
    const usesKey = auth === 'api_key' || auth === 'bearer';
    return {
        username: { display: auth === 'basic', required: auth === 'basic' && !splunk },
        password: { display: auth === 'basic' && !splunk, required: auth === 'basic' && !splunk },
        api_key_header: { display: auth === 'api_key', required: auth === 'api_key' },
        api_key: { display: usesKey && !splunk, required: usesKey && !splunk },
        splunk_credential: { display: splunk, required: splunk },
    };
}

export function applyLayout(prev) {
    if (!prev || !prev.data) {
        return prev;
    }
    const source = valueOf(prev, 'credential_source') === SPLUNK ? SPLUNK : LOCAL;
    const wanted = layout(source, valueOf(prev, 'auth_type'));
    let data = null;
    DEPENDENT.forEach((field) => {
        const entry = prev.data[field];
        if (!entry) {
            return;
        }
        const want = wanted[field];
        const modified = entry.modifiedEntitiesData || {};
        const help = field === 'username' ? USERNAME_HELP[source] : modified.help;
        if (entry.display === want.display && modified.required === want.required
            && modified.help === help) {
            return;
        }
        data = data || { ...prev.data };
        const nextModified = { ...modified, required: want.required };
        if (help !== undefined) {
            nextModified.help = help;
        }
        data[field] = { ...entry, display: want.display, modifiedEntitiesData: nextModified };
    });
    if (valueOf(prev, 'credential_source') === null && prev.data.credential_source) {
        // Credentials saved before the option existed store their own secret.
        data = data || { ...prev.data };
        data.credential_source = { ...prev.data.credential_source, value: LOCAL };
    }
    return data ? { ...prev, data } : prev;
}

class AccountFormHook {
    constructor(globalConfig, serviceName, state, mode, util) {
        this.util = util;
        this.mode = mode;
    }

    sync() {
        this.util.setState((prev) => applyLayout(prev));
    }

    onCreate() {
        this.sync();
    }

    onEditLoad() {
        this.sync();
    }

    onChange(field) {
        if (field === 'credential_source' || field === 'auth_type') {
            this.sync();
        }
    }
}

export default AccountFormHook;
