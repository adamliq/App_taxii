# Licoryx TAXII and Splunk Enterprise Security: getting TAXII intel into a finding's threat intelligence views

Research notes, written 2026-12-20. Unless a version is named, statements are about
Splunk Enterprise Security (ES) 8.x, checked against the newest docs available
(mostly 8.8/8.9). Each source is linked inline. Text marked **(inference)** is our own
conclusion and is not stated by Splunk. Text marked **(unverified)** still has to be
checked in your ES instance.

---

## 1. Short answer

* In ES 8.x a finding shows threat intel in two places. One is the **Threat intelligence** section of the
  analyst-queue side panel ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/mission-control/review-threat-intelligence-attributes-for-a-finding-in-splunk-enterprise-security)).
  The other is the **Intelligence** tab of an investigation ([8.8](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.8/mission-control/investigate-observables-related-to-an-investigation-in-splunk-enterprise-security)).
  The official docs say **both are filled only by Threat Intelligence Management (Cloud) (TIM Cloud)**, from the *active
  TIM threat list*. They are **not** filled from ES's native threat-intel KV collections
  ([8.5 overview](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/overview-of-threat-intelligence-in-splunk-enterprise-security), [8.8](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/threat-intelligence)).
* So nothing Licoryx TAXII writes into Splunk will show up in those views: not its index, not
  `licoryx_taxii_intel`, and not even ES's own `*_intel` collections. To get a TAXII feed there, **add the same
  TAXII 2.x server as a TIM Cloud "TAXII v2.x" source and put it on the active threat list.** This works on Splunk Cloud ES, and on on-prem ES only through Cloud Connect.
* **Recommended for Licoryx data:** also map the Licoryx indicators into ES's **native** intel through a scheduled
  `outputlookup`. ES threat matching then produces `threat_activity` matches and *Threat Activity Detected* findings.
  The matched value appears on the finding as an observable (`threat_match_value` / `threat_match_field`), and analysts can review it on the *Threat findings* dashboard.
  Use TIM Cloud for the Intelligence tab, and Licoryx plus native intel for matching and detection.
* One secondary source disagrees: a Lantern 8.5 article says the Intelligence tab shows matches against native collections. Test this in your own instance (section 5).

---

## 2. How it works in ES

### 2.1 Two intel paths in ES 8.x

| | Native threat intelligence (the "Threat Intelligence Framework", TIF) | Threat Intelligence Management (Cloud), TIM Cloud |
|---|---|---|
| Docs scope | Native pages say they "apply only to users using native threat intelligence ... not Threat Intelligence Management (Cloud)" ([8.9 supported types](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security)) | Filed under "Cloud Threat Intelligence (Splunk Cloud or Cloud Connect)" ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-intelligence-sources-in-splunk-enterprise-security)) |
| Where intel lands | KV collections `ip_intel`, `http_intel`, `file_intel`, `email_intel`, `certificate_intel`, `process_intel`, `registry_intel`, `service_intel`, `user_intel` (plus `domains`), defined in `DA-ESS-ThreatIntelligence/collections.conf` ([8.9 KV collections](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/threat-intelligence-kv-store-collections-in-splunk-enterprise-security)) | Lantern (8.5, secondary) says "The tim_iocs collection holds all TIM Cloud intelligence" ([Lantern](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Enriching_threat_intelligence_with_cloud-based_sources_in_Enterprise_Security_8.5)). With Cloud Connect, indicators are also "uploaded directly into the native threat intelligence collections" ([8.9 Cloud Connect](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/introduction/splunk-cloud-connect-data-management)) |
| Used by | Threat matching searches → `threat_activity` index → *Threat Activity Detected* → findings; *Threat findings* / *Indicators* dashboards | Finding side panel **Threat intelligence** section; investigation **Intelligence** tab (priority score per observable) |
| Availability | All ES | "automatically included with Splunk Enterprise Security cloud deployments"; the compatibility table lists on-premises as "Not available" ([8.9 compatibility](https://help.splunk.com/en/splunk-enterprise-security-8/release-notes-and-resources/8.9/splunk-enterprise-security-release-notes/compatibility-and-regional-availability)); on-prem can use Cloud Connect (section title above) |
| Retention | Not limited ("Data limits do not impact native threat intelligence") | 60 days, 0.5 GB per collection ([8.9 KV collections](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/threat-intelligence-kv-store-collections-in-splunk-enterprise-security)) |

### 2.2 What feeds which view

```mermaid
flowchart LR
  subgraph Sources
    T[TAXII 2.x server]
  end
  subgraph Native["Native intel (TIF)"]
    N1[ES TAXII 2 data source<br/>ES 8.2+]
    N2[Licoryx TAXII<br/>sourcetype taxii2:stix]
    N3[outputlookup local_*_intel<br/>or lookup:// source]
    KV[(ip_intel / http_intel /<br/>file_intel / email_intel ...)]
    TM[Threat matching searches]
    TA[(threat_activity index<br/>Threat_Intelligence DM)]
    TAD[Threat Activity Detected<br/>event-based detection]
    DASH[Threat findings /<br/>Indicators dashboards]
  end
  subgraph TIM["TIM Cloud (Splunk Cloud / Cloud Connect)"]
    S[TIM source 'TAXII v2.x']
    TL[Active threat list]
  end
  F[Finding / investigation<br/>observables]
  UI1[Finding side panel:<br/>Threat intelligence]
  UI2[Investigation:<br/>Intelligence tab]

  T --> N1 --> KV
  T --> N2 --> N3 --> KV
  KV --> TM --> TA --> TAD --> F
  TA --> DASH
  T --> S --> TL
  TL --> UI1
  TL --> UI2
  F -. observables .-> UI1
  F -. observables .-> UI2
```

How the steps connect, with sources:

1. **Intel sources → KV collections (native).** TAXII, lookup files, Splunk events (`| outputlookup local_<type>_intel append=t`), and the upload REST API are all documented as native sources ([8.9 add sources](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)). The collection is chosen by the fields the parser extracts: "if a feed extracts an ip and/or domain field, it's routed to the ip_intel collection", `url` goes to `http_intel`, and `file_hash` goes to `file_intel` ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Configuring_native_threat_intelligence_sources_in_Enterprise_Security_8.5)). Lantern also says the `*_intel` collections are "intel repositories" and that matching runs against the derived `threatintel_by_*` collections ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Detecting_threats_and_enriching_investigations_with_native_threat_intelligence_in_Enterprise_Security_8.5)).
2. **Threat matching.** This is set up under *Configure > Threat intelligence > Threat matching*. Each source has a cron interval, earliest/latest, max aggregate values, datasets (data model, object, event filter, match fields, aggregates) and a status. "The events generated by these threat matching searches are tagged for the threat intelligence data model and populate the threat_activity index" ([8.9 threat matching](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security)).
3. **Threat Activity Detected → finding.** In 8.0 the old 7.x correlation search became an event-based detection. It "creates either intermediate findings in the risk index or findings in the notable index" ("Events cannot be sent to both indexes"). Only findings in the notable index appear in the analyst queue, and the detection "works the same as in ES prior releases unless the detection is edited and saved" ([8.0 detections](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/detections)).
4. **Finding → observables.** ES takes observables from a fixed list of fields. The list includes `src`, `dest`, `src_ip`, `dest_ip`, `threat_ip`, `url`, `file_hash`, `dns`, `sender`, `recipient`, `user`, `*_dns`, `risk_object`, `threat_object` and `threat_match_value`. It does **not** include `domain`, `threat_domain`, `threat_url`, `threat_file_hash` or `threat_email`. Some fields need a companion field: `threat_match_value` needs `threat_match_field`, `risk_object` needs `risk_object_type`, and `threat_object` needs `threat_object_type` ([8.9 observable fields](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/mission-control/fields-containing-observables-in-splunk-enterprise-security), [8.2](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/mission-control/fields-containing-observables-in-splunk-enterprise-security)).
5. **Observables → threat-intel views (TIM Cloud only).**
   * Finding side panel, **Threat intelligence** section (since 8.1, [8.1 release notes](https://help.splunk.com/en/splunk-enterprise-security-8/release-notes-and-resources/8.1/splunk-enterprise-security-release-notes/release-notes-for-splunk-enterprise-security)). It lists "threat actors, MITRE tactics, CVEs, and malware associated with one or more observables", "reported by intelligence sources contributing to active threat lists in the Threat Intelligence Management (Cloud) system". "You can see threat intelligence data only if your admin has set up Threat Intelligence Management (Cloud)" ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/mission-control/review-threat-intelligence-attributes-for-a-finding-in-splunk-enterprise-security)).
   * Investigation **Intelligence** tab. The path is Mission Control > analyst queue > *View details* > *Intelligence*. Each observable has a priority score, a passthru score and a normalized score. The priority score "aggregates the normalized scores from all the IOCs to create one score for that observable" ([8.8](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.8/mission-control/investigate-observables-related-to-an-investigation-in-splunk-enterprise-security)).
   * "Threat intelligence data shown on the Intelligence page of an investigation is only from Threat Intelligence Management (Cloud), not from native threat intelligence KV store collections" ([8.5](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/overview-of-threat-intelligence-in-splunk-enterprise-security), same wording in [8.8](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/threat-intelligence) and 8.9). "To view the Intelligence tab in investigations, you need to activate at least one TIM Cloud source" and create at least one threat list ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-intelligence-sources-in-splunk-enterprise-security)).
   * TIM threat lists have limits: "no more than five threat lists", "no more than 10 intelligence sources for a threat list", "only one threat list at a time" can be active. "The intelligence data shown in investigation comes from only the threat list you activate". Editing them requires the `edit_intelligence_management` capability, which `ess_admin` and `ess_analyst` have ([8.9 threat lists](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-lists-in-splunk-enterprise-security), [8.5](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/configure-threat-lists-in-splunk-enterprise-security)).

> **Conflicting secondary source.** Lantern's ES 8.5 article says observables in the
> Intelligence tab appear "matched against the indicators of compromise from the native threat intel
> collections". It still assumes a TIM Cloud source and a threat list are active ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Detecting_threats_and_enriching_investigations_with_native_threat_intelligence_in_Enterprise_Security_8.5)).
> The official docs take precedence, but check this in your lab (section 5). One more caveat: the ES 8.3 user guide had a page
> "Review records from native threat collections", so at least in 8.3 native records appeared somewhere in that UI.

### 2.3 ES 7.x terminology and notes

| 7.x | 8.x | Source |
|---|---|---|
| Notable event / Incident Review | Finding / analyst queue (Mission Control) | |
| Threat-matching searches ("Threat Gen") | Threat matching (the *Threat findings* dashboard has a "Threat match detections" key indicator) | [8.x terminology PDF](https://www.splunk.com/en_us/pdfs/infographics/splunk-enterprise-security-8-x-tech-talk-2025.pdf), [8.9 dashboards](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/threat-intelligence-dashboards) |
| Threat match / threat activity | Threat findings | same PDF |
| Threat artifact | Indicator (*Indicators* dashboard reads the threat collection KV store) | same PDF, [8.9 dashboards](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/threat-intelligence-dashboards) |
| *Configure > Data Enrichment > Threat Intelligence Management > New* | *Configure > Threat intelligence > Data sources > + Data source* (8.8/8.9; 8.2 says "New") | [7.3](https://help.splunk.com/splunk-enterprise-security-7/administer/7.3/threat-intelligence/download-threat-intelligence-data-from-intelligence-feed-rest-apis-to-splunk-enterprise-security), [8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security) |

* In ES 7.x with Splunk Mission Control, the **Intelligence** tab of an incident shows observables with priority scores "after you set up Threat Intelligence Management in Splunk Mission Control". The same companion-field rules apply ([7.x Mission Control](https://help.splunk.com/en/splunk-enterprise-security-7/mission-control/investigate-and-respond-to-threats/detect-and-manage-threats-with-threat-intelligence-management/investigate-observables-in-splunk-mission-control)).
* Native ES before 8.2 supports **only TAXII 1.0/1.1** ([8.0](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security), [7.3](https://help.splunk.com/splunk-enterprise-security-7/administer/7.3/threat-intelligence/download-threat-intelligence-data-from-intelligence-feed-rest-apis-to-splunk-enterprise-security)). TAXII 2.0/2.1 arrived in 8.2 ([8.2 release notes](https://help.splunk.com/en/splunk-enterprise-security-8/release-notes-and-resources/8.2/splunk-enterprise-security-release-notes/release-notes-for-splunk-enterprise-security); that page also contains a stale line saying only 1.0/1.1 are supported). "Splunk Cloud Platform customers running ES versions prior to ES 8.2 can optionally use TAXII 2.x for ingestion via the Splunk Threat Intelligence Management (TIM) service" ([Lantern CTIS](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Integrating_with_the_ASD_CTIS/Overview)). On those older versions, Licoryx plus native intel is a way to use TAXII 2 data on-prem.
* ES 7.3 on Splunk Cloud required `https://` URLs for all threat-intel downloads ([7.3](https://help.splunk.com/splunk-enterprise-security-7/administer/7.3/threat-intelligence/download-threat-intelligence-data-from-intelligence-feed-rest-apis-to-splunk-enterprise-security)). The 8.9 page does not repeat this, so it is **(unverified)** for 8.x.

---

## 3. Options for getting TAXII data into ES

| Option | What it does | Reaches finding Threat intelligence section / Intelligence tab? | Reaches native threat matching (threat_activity, Threat Activity Detected)? | Splunk Cloud | Effort | Pros | Cons |
|---|---|---|---|---|---|---|---|
| **A. TIM Cloud "TAXII v2.x" source** | TIM polls your TAXII 2.x server. The indicators go into the active threat list. | **Yes**: the only documented route (**inference** from the TIM-only statement; the sources page itself does not say so) | Only with Cloud Connect, which uploads into native collections ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/introduction/splunk-cloud-connect-data-management)); for pure Splunk Cloud **(unverified)** | Yes (Cloud ES, or on-prem with Cloud Connect) | Low (UI) | Fills the Intelligence tab and finding panel; priority scoring; 15-min polling; Basic, API key, Bearer and certificate auth; multiple subscriptions ([8.9 TIM sources](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/supported-threat-intelligence-sources-in-splunk-enterprise-security)) | Server must be reachable from Splunk's cloud service (**inference**); 6 h initial lookback; up to 3 clients/feeds per TAXII source ([8.8 premium](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/threat-intelligence/available-premium-intelligence-sources-for-splunk-enterprise-security), [Lantern CTIS](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Integrating_with_the_ASD_CTIS/Overview)); no tuning of interval, timeouts or size; 60-day retention; observable types limited to MD5, SHA1, SHA256, IP4, IP6, DOMAIN, URL, CIDR_BLOCK, SOFTWARE, EMAIL_ADDRESS, REGISTRY_KEY; not available on-prem without Cloud Connect |
| **B. ES native TAXII 2 data source** (ES 8.2+) | *Configure > Threat intelligence > Data sources > + Data source*: collection URL, Credential Management, POST args `earliest` (first run only), `cert_file`, `key_file`, Weight ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)) | No (native KV only) | Yes | Yes | Low (UI) | Native diagnostics (`index=_internal sourcetype="threatintel:download"`, Threat intelligence audit) | "The STIX pattern syntax used in STIX "indicator" objects ... is not currently supported", so pattern-only TAXII 2.1 indicators may yield nothing (**inference**); no authenticated proxies; default interval 43200 s; TAXII 1.x only before 8.2 |
| **C. Licoryx TAXII → native intel** (`outputlookup` to `local_<type>_intel` or a dedicated `lookup://` source) | A saved search maps Licoryx's already extracted observables to ES intel fields | No (native KV only) | Yes | Yes (no REST, no files) | Medium (one saved search plus a data source) | Licoryx parses STIX patterns itself; full control of expiry and revocation, weight and threat category; works on ES < 8.2; keeps raw STIX searchable | You own the mapping; `local_*` lookups do not prune themselves; native weight does not count towards the TIM priority score ([Lantern](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Enriching_threat_intelligence_with_cloud-based_sources_in_Enterprise_Security_8.5)) |
| **D. Threat Intelligence REST API** (`/services/data/threat_intel/item/{collection}`, `/upload` with STIX/OpenIOC/CSV) | Push rows or files into native collections | No | Yes | Needs management port 8089 credentials from a support case | High | Per-item control; `DELETE` disables an item from matching ([8.0](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security)) | Filed under **Deprecated APIs** in the 8.0 to 8.9 references ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/api-reference/8.9/deprecated-apis/threat-intelligence-endpoints/threat-intelligence-api-reference)); `threat_group_intel` is not an accepted collection; needs `edit_threat_intel_collections` |
| **E. Legacy Splunk Intelligence Management (TruSTAR) TAXII client** | Ingested third-party TAXII into SIM enclaves | n/a | n/a | n/a | n/a | — | TAXII 1.2 / STIX 1.2 only ([SIM docs](https://docs.splunk.com/Documentation/SIM/latest/User/Othersources), via search snippets); legacy support ended January 30, 2026 ([support policy](https://www.splunk.com/en_us/legal/splunk-software-support-policy.html)). **Do not use.** |

Third-party apps: Splunkbase 10671, *TAXII 2.1 STIX Threat Intelligence Add-on* (developer-supported, v1.0.0, Dec 4 2026), converts indicators into ES threat-intel lookups. This is the same native path as option C ([Splunkbase 10671](https://splunkbase.splunk.com/app/10671)). SOCRadar (7876) and Resecurity (8067) ingest TAXII data into Splunk but do not mention ES integration. Splunk's CTIS app publishes STIX outbound ([CTIS](https://splunk.github.io/ctis-taxii-splunk-app)). We found no SOAR connector that feeds the Intelligence tab.

**Decision:**

* If the goal is literally "intel visible in the finding's Threat intelligence section or the investigation's Intelligence tab", use **A**.
* If the goal is "TAXII indicators create findings, and the match is visible on the finding", use **C**, or **B** on 8.2+ when the feed contains parseable observables.
* A and C are complementary. Point both at the same TAXII collection.

---

## 4. Recommended implementation for Licoryx TAXII

### 4.1 Make the feed show up in the Intelligence tab (TIM Cloud, option A)

1. Check eligibility. You need Splunk Cloud ES 8.x, or on-prem ES with Cloud Connect, and TIM Cloud must be licensed and available in your region ([8.9 compatibility](https://help.splunk.com/en/splunk-enterprise-security-8/release-notes-and-resources/8.9/splunk-enterprise-security-release-notes/compatibility-and-regional-availability)).
2. Go to *Configure > Threat intelligence > Data sources*, find the **TAXII v2.x** source, and select **Activate**. Enter the TAXII server URL, credentials, PEM contents (if needed) and the collections in *Configurations* ([8.8 configure sources](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/threat-intelligence/configure-threat-intelligence-sources-in-splunk-enterprise-security), [8.8 premium sources](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/threat-intelligence/available-premium-intelligence-sources-for-splunk-enterprise-security)). Use the same server and collection as the Licoryx feed. In Licoryx, `| taxii2fetch feed=<name> limit=10` and the **TAXII 2 Feed Sample** dashboard show what the server returns.
3. If the server is behind a firewall, allow Splunk's cloud egress. The doc mentions firewall rules and a proxy for custom sources ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-intelligence-sources-in-splunk-enterprise-security)). The egress IPs are **(unverified)**; ask Splunk Support.
4. Go to *Configure > Threat intelligence > Threat lists* and add the source to a threat list (at most 10 sources). Set its weight, which raises its influence on the priority score, and make that list the **active** one ([8.9 threat lists](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-lists-in-splunk-enterprise-security)).
5. Make sure your detections output the indicator values in **observable fields** (`src`, `dest`, `src_ip`, `dest_ip`, `url`, `file_hash`, `dns`, `sender`, ... see 2.2 step 4). Lantern says event-based detections "can be edited to capture IOCs as observables, surfacing them in the Investigation Intelligence tab" ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Detecting_threats_and_enriching_investigations_with_native_threat_intelligence_in_Enterprise_Security_8.5)).

### 4.2 Make Licoryx indicators create findings (native intel, option C)

#### Which native target to write to

The docs offer two event-driven targets ([8.9 add sources](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)):

* **C1, preferred: a dedicated lookup source per intel type.** Create a *Managed Lookup* in `SA-ThreatIntelligence` (*Security content > Content management > Create New Content > Managed Lookup*, CSV with headers). Then add a data source with URL `lookup://<lookup_definition>`, an optional Weight, and Fields (Fields is needed when one lookup holds several intel types). Licoryx rewrites the CSV completely on every run (`append=false`), so revoked and expired indicators disappear from the source. Whether the threatlist modular input then also removes those rows from `ip_intel` etc. is **(unverified)**; test it (section 5).
* **C2: `| outputlookup local_<type>_intel append=t`.** This is documented, but "The local_<threat intelligence type>_intel lookup files do not automatically prune themselves". `append=f` overwrites the whole lookup, including rows from other users. Only use C2 if Licoryx is the sole writer to that `local_*` lookup.

Schedule the export after *TAXII2 - Build Intel Lookup* (hourly at :07). ES says the scheduled search's run time should be greater than the threat intel source's interval.

#### Required headers (ES 8.9)

Per [8.9 supported types](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security), each type has a required header list with **no spaces after commas**:

| ES collection | Required header (8.9) | Licoryx observable |
|---|---|---|
| `ip_intel` | `description,ip,weight` | `threat_ip` |
| `ip_intel` (domain; `ip_intel` supports `domain` and the router sends domains there, [Lantern](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Configuring_native_threat_intelligence_sources_in_Enterprise_Security_8.5)) | `description,domain,weight` (the "domains" type) | `threat_domain` |
| `http_intel` | **(confirm in the 8.9 table)**, expected to contain `description`, `url`, `weight` | `threat_url` |
| `file_intel` | **(confirm in the 8.9 table)**, expected to contain `description`, `file_hash`, `weight` (optionally `file_name`) | `threat_file_hash` |
| `email_intel` | **(confirm in the 8.9 table)**, expected to contain `description`, `src_user`, `weight` | `threat_email` |

The `http_intel`, `file_intel` and `email_intel` header names above were not quoted in our verified notes. Copy them exactly from the 8.9 "Supported types" table before going live.

#### Field mapping (Licoryx → ES native intel)

| Licoryx field (`taxii2:stix` / `licoryx_taxii_intel`) | ES intel field | Notes |
|---|---|---|
| `threat_ip` / `observable_type=ip` | `ip` | Lower-cased by Licoryx |
| `threat_domain` / `domain` | `domain` | Goes to `ip_intel` |
| `threat_url` / `url` | `url` | Case kept |
| `threat_file_hash` / `file_hash` | `file_hash` | |
| `threat_email` / `email` | `src_user` **(confirm header)** | |
| `weight` (`x_splunk_taxii2.weight`, 1-100) | `weight` | ES: integer 1-100, default 60; "A higher weight will result in higher risk scores for corresponding intelligence matches" ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security)). You can also set it at source level. |
| `x_splunk_taxii2.feed` (`threat_feed`), `stix_id`, `stix_name`, `threat_category` | `description` | e.g. `licoryx:<feed> <stix_name> (<stix_id>) [<threat_category>]`. This is how analysts trace a match back to the STIX object. |
| `threat_category` | data source **Type** | Lantern: "The type is used to identify the threat category of IOCs in threat intel reporting", with convention `threatlist_<intel_type>` ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Configuring_native_threat_intelligence_sources_in_Enterprise_Security_8.5)) |
| (data source name) | `threat_key`, `time` | Added automatically during normalization. `threat_key` lets you "attribute threat alerts back to this specific feed" (same Lantern page). Do **not** write them yourself. Name sources `licoryx_<feed>_<type>` so `threat_key` identifies Licoryx and the feed. |
| `valid_until`, `revoked` | (filter) | Rows are excluded before export (see below). There is no documented native expiry column. |
| `modified`, `valid_from` | — | Not exported (optional: append to `description`) |

* **threat_group_intel:** we found no documented way to write threat-group/attribution rows from a lookup, and the item REST endpoint does not accept `threat_group_intel`. Only TIM/Cloud Connect fills a "dedicated threat group collection" ([8.9 Cloud Connect](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/introduction/splunk-cloud-connect-data-management)). Put the attribution in `description` instead.
* **Dedup and keys:** the native primary key combines the source name and the observable value (e.g. `my_threat_intel|https://urlA`), and "the last value is used ... if duplicate observables exist" ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security)). Licoryx already keeps one row per (feed, type, value), with the newest indicator winning. With one source per feed and type, rows never overwrite each other between feeds.
* **Revocation and expiry:** *TAXII2 - Build Intel Lookup* already drops indicators whose latest version is revoked or whose `valid_until` has passed, and indicators not modified in 365 days. Exporting **from `licoryx_taxii_intel_lookup`** and fully rewriting the C1 lookup keeps ES in sync, provided the modular input removes vanished rows **(unverified)**. If it does not, or for an urgent removal, use the threat-findings allowlist ("Allowlist by threat_match_value", [8.9](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/threat-intelligence-dashboards)). Another option is the deprecated `DELETE /services/data/threat_intel/item/{collection}/{item_key}`, which disables an item from matching ([8.0](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security), [8.9 API](https://help.splunk.com/en/splunk-enterprise-security-8/api-reference/8.9/deprecated-apis/threat-intelligence-endpoints/threat-intelligence-api-reference)).

#### SPL (one saved search per type; example for IP and URL)

These searches read the Licoryx KV lookup, so revocation, expiry, lower-casing and dedup are already done. Put them in a local app on the ES search head, *not* in `licoryx_taxii/default` (this doc is a design note; the app does not ship them). Replace the `outputlookup` target with your managed lookup definition (C1) or `local_ip_intel` (C2). Before using `append=true` with C2, read the pruning warning above.

```spl
| inputlookup licoryx_taxii_intel_lookup where observable_type="ip"
| where revoked!="true"
| eval ip=value,
       weight=coalesce(tonumber(weight), 60),
       description="licoryx:" . feed . " " . coalesce(indicator_name, "") . " (" . indicator_id . ")"
         . if(isnotnull(threat_category) AND threat_category!="", " [" . threat_category . "]", "")
| table description ip weight
| outputlookup licoryx_es_ip_intel append=false override_if_empty=false
```

```spl
| inputlookup licoryx_taxii_intel_lookup where observable_type="domain"
| eval domain=value, weight=coalesce(tonumber(weight), 60),
       description="licoryx:" . feed . " " . coalesce(indicator_name, "") . " (" . indicator_id . ")"
| table description domain weight
| outputlookup licoryx_es_domain_intel append=false override_if_empty=false
```

```spl
| inputlookup licoryx_taxii_intel_lookup where observable_type="url"
| eval url=value, weight=coalesce(tonumber(weight), 60),
       description="licoryx:" . feed . " " . coalesce(indicator_name, "") . " (" . indicator_id . ")"
| table description url weight
| outputlookup licoryx_es_http_intel append=false override_if_empty=false
```

Use the same pattern for `file_hash` (to `file_intel`) and `email` (to `email_intel`, column per the confirmed header). Then register each lookup as a data source, for example
`lookup://licoryx_es_ip_intel` with Weight 60 and Type `threatlist_ip` ([8.9 custom lookup source](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/native-threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)).
If you want one source per feed (so `threat_key` names the feed), add `where feed="<name>"` and write one lookup per feed.

#### Required ES settings

1. **Threat matching:** *Configure > Threat intelligence > Threat matching*. Turn on the sources and datasets that cover your telemetry (IP: Network_Traffic/Intrusion/Web; URL: Web; hash: Endpoint/Malware; email: Email). The docs give only example match fields, so check the defaults in the UI ([8.0](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security), [8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security)). Matching only works on CIM-mapped data.
2. **Threat Activity Detected** event-based detection must be enabled. To get a finding in the analyst queue (and not only an intermediate finding in the risk index), it must be saved to create **findings** ([8.0 detections](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/detections)). Its output contains `threat_match_field` and `threat_match_value`, which together form an observable pair.
3. **Optional custom detection:** a correlation on Licoryx data (e.g. `| lookup licoryx_taxii_intel_lookup value AS dest_ip`) must output documented observable fields (`dest_ip`, `url`, `file_hash`, `threat_match_field`+`threat_match_value`, `threat_object`+`threat_object_type`). Licoryx's own `threat_domain`, `threat_url`, `threat_file_hash` and `threat_email` are **not** observable fields; only `threat_ip` is.

#### Permissions and capabilities

| Task | Capability / role | Source |
|---|---|---|
| Edit threat matching | admin role with `edit_modinput_threatmatch` | [8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/turn-on-threat-matching-searches-in-splunk-enterprise-security) |
| TIM sources / threat lists | `edit_intelligence_management` (in `ess_admin`, `ess_analyst`) | [8.9](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/threat-intelligence/cloud-threat-intelligence-splunk-cloud-or-cloud-connect/configure-threat-lists-in-splunk-enterprise-security) |
| Threat-intel REST API | `edit_threat_intel_collections` | [8.9 API](https://help.splunk.com/en/splunk-enterprise-security-8/api-reference/8.9/deprecated-apis/threat-intelligence-endpoints/threat-intelligence-api-reference) |
| Export saved search | Owner needs read on `licoryx_taxii_intel_lookup` and write on the target lookup (the lookup definition must be shared to where the search runs) | (general Splunk) |

#### Verifying end to end

1. Pick a test indicator in Licoryx (e.g. an IP with `| inputlookup licoryx_taxii_intel_lookup where observable_type="ip" | head 1`), or a dedicated test object from your own TAXII server.
2. Confirm the export with `| inputlookup licoryx_es_ip_intel | search ip=<value>`.
3. Confirm ingestion with `index=_internal sourcetype="threatintel:download" stanza=<source name>`, looking for `status="Wrote records to collection"` ([Lantern 8.5](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Working_with_threat_intelligence_sources_in_Enterprise_Security_8.5/Configuring_native_threat_intelligence_sources_in_Enterprise_Security_8.5)). Also check *Analytics > Audit > Threat intelligence audit*, and `| inputlookup ip_intel | search ip=<value>` (the result should show your `threat_key`). The *Indicators* dashboard should list it too.
4. Generate a matching event in a CIM-mapped source covered by threat matching. For example, send traffic to the IP through a monitored firewall or proxy, or index a test event with a sourcetype already tagged for Network_Traffic / Web, with `dest_ip=<value>`. Wait for the threat matching interval.
5. Run `index=threat_activity threat_match_value=<value>`, and open *Analytics > Security intelligence > Threat intelligence > Threat findings* (filter by Threat Key / Threat Collection) ([8.9](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/threat-intelligence-dashboards)).
6. After the next *Threat Activity Detected* run, the finding appears in the analyst queue. Open the side panel: the matched value should be an observable. Check the **Threat intelligence** section. Then *View details* → **Intelligence** tab: per the docs, intel and priority scores appear only if the value is also in the active TIM threat list (4.1).
7. For the TIM path, make sure the same indicator is in the TAXII collection used by the TIM source. Wait for a poll (15 min) and repeat step 6.

---

## 5. Validation checklist and open questions

**Checklist**

- [ ] ES version and deployment recorded (Cloud / on-prem + Cloud Connect / on-prem only).
- [ ] TIM Cloud available: *Configure > Threat intelligence > Data sources* shows TIM sources with an *Activate* button.
- [ ] TIM TAXII v2.x source active, server reachable, threat list created and **active**.
- [ ] *TAXII2 - Build Intel Lookup* enabled, `taxii2_index` macro set, and `licoryx_taxii_intel_lookup` populated.
- [ ] Export searches scheduled after the build search; lookups registered as data sources (Type, Weight).
- [ ] Header names for `http_intel`, `file_intel` and `email_intel` copied from the 8.9 table.
- [ ] `threatintel:download` logs show records written; rows visible in `ip_intel` etc. with the expected `threat_key`.
- [ ] Threat matching datasets cover your telemetry; Threat Activity Detected enabled and creating findings.
- [ ] Test event → `threat_activity` → finding → observable → Threat intelligence section / Intelligence tab.
- [ ] Revoke or expire the test indicator at the TAXII server → after the next build and export runs, check whether it leaves `ip_intel` and stops matching.

**Open questions (to confirm in your ES)**

1. **Does the Intelligence tab ever use native intel?** The official docs (8.5, 8.8, 8.9) say no; Lantern 8.5 says matches against native collections appear there. Test: put a value **only** in a Licoryx-fed native source (not in TIM), trigger a finding, and look at the tab.
2. **Pure Splunk Cloud: does TIM write into the native `*_intel` collections** (as documented for Cloud Connect), so that TIM intel also drives threat matching? Check for TIM-origin rows in `| inputlookup ip_intel`.
3. **Does a `lookup://` source remove rows** that disappear from the lookup, or does it only add and update? This decides whether full-rewrite expiry works.
4. Exact required headers for `http_intel`, `file_intel` and `email_intel`, and whether `ip_intel` accepts IP and domain rows from one lookup or needs two sources.
5. TIM TAXII v2.x source limits in 8.9: the 8.8 page says up to three clients (A/B/C), but the 8.9 premium-sources URL returns 404. Also the egress IPs to allowlist on your TAXII server.
6. Whether 8.x Splunk Cloud still requires `https://` for native TAXII URLs (documented only for 7.3), and the exact `type` value of a native TAXII 2 `threatlist://` stanza.
7. Whether STIX pattern-only indicators really yield nothing with the native ES TAXII 2 source. The docs only say pattern syntax is unsupported for STIX parsing. Compare with Licoryx's `taxii2fetch` output for the same collection.
8. Community reports (not confirmed by Splunk): the shipped Threat Activity SPL may have an inverted `risk_hash` if() ([community](https://community.splunk.com/t5/Splunk-Enterprise-Security/Threat-activity-Errors-in-correlation-search-related-to-RBA/m-p/601904)), and generated match SPL may default `threat_match_field` to `src` for DNS matches ([community](https://community.splunk.com/t5/Splunk-Enterprise-Security/Threat-Intelligence-Management-Wrong-threat-match-field/td-p/632491)). Check this if match fields look wrong.
