/*
 * UCC form hook of the "TAXII 2 Feed" input form (globalConfig.json:
 * pages.inputs.services[taxii2_feed].hook).
 *
 * The API root and Collection dropdowns list values read live from the TAXII
 * server.  UCC refreshes a dropdown whenever one of its "dependencies"
 * changes, and on such a change it also sets the dropdown's value to null.
 * That is right for the URL (the old choices belong to another server), but
 * not for the credential, the TAXII version or the proxy checkbox: rotating
 * the credential of an existing feed must not lose its API root and
 * collection.  This hook:
 *
 *  - restores the API root and Collection values after a change of the
 *    credential, TAXII version or "Use proxy" (the lists are still refreshed
 *    with the new settings);
 *  - after a URL change, makes the Collection list follow the cleared API
 *    root (UCC would otherwise still ask for the collections of the API root
 *    chosen for the previous URL).
 *
 * The server re-checks everything on save (verify-on-save), and refuses an
 * edit that blanks a stored API root while the URL is unchanged.
 */

const KEEP_ON = ['account', 'taxii_version', 'use_proxy'];
const KEPT = ['api_root', 'collection'];

function valueOf(state, field) {
    const entry = state && state.data && state.data[field];
    return entry && entry.value !== undefined ? entry.value : null;
}

function isBlank(value) {
    return value === null || value === undefined || value === '';
}

class FeedFormHook {
    constructor(globalConfig, serviceName, state, mode, util) {
        this.util = util;
        this.mode = mode;
        this.kept = {};
        KEPT.forEach((field) => {
            this.kept[field] = valueOf(state, field);
        });
    }

    onChange(field, value) {
        if (KEPT.indexOf(field) !== -1) {
            this.kept[field] = value;
            return;
        }
        if (field === 'url') {
            this.kept = { api_root: null, collection: null };
            this.util.setState((prev) => {
                const coll = prev.data && prev.data.collection;
                const deps = coll && coll.dependencyValues;
                if (!deps || isBlank(deps.api_root)) {
                    return prev;
                }
                const data = { ...prev.data };
                data.collection = {
                    ...coll,
                    dependencyValues: { ...deps, api_root: valueOf(prev, 'api_root') },
                };
                return { ...prev, data };
            });
            return;
        }
        if (KEEP_ON.indexOf(field) === -1) {
            return;
        }
        const kept = { ...this.kept };
        this.util.setState((prev) => {
            let data = null;
            KEPT.forEach((name) => {
                const entry = prev.data && prev.data[name];
                if (entry && isBlank(entry.value) && !isBlank(kept[name])) {
                    data = data || { ...prev.data };
                    data[name] = { ...entry, value: kept[name] };
                }
            });
            return data ? { ...prev, data } : prev;
        });
    }
}

export default FeedFormHook;
