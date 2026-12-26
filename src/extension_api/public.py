"""EW.Ext/1.0 host API. The extension only receives its three-field request.

The trusted controller supplies a verified catalog and a private absolute directory.
A 2.0 runtime index requires expected=runtime_pin from a trusted installation.
The handler API, event API and delivery keys stay at 1.0. The runtime index
admits direct reply readers only on reply.prepare with an available source.
migrate_state converts the private ledger while stopped. The installer checks
current ownership, source and target pins, exclusive access and rollback rights.
authorize(event, module_id) must freshly verify the current session, source revision,
READ permission, stop flag and quota. Return project, run, task, account (digest),
epoch (nonnegative integer), permissions, topics, active=True and quota=True.
For publish, authorize(event, None) independently checks source access, including
for events with no subscribers. It cannot grant any module permission. Source
and module grants must name the same account and epoch. Both are checked during
delivery and on replay. The controller may explicitly observe a skill configured
with auto=True only if authorize(event, module_id) also returns auto=True.
The default remains false. Publish never starts skills.
Additional I02 claims, e.g. input revision, participate in replay validation.
external(name, sha256) checks enabled status, provenance, location and actual bytes.

observe(alias, operation, event, data, *, topics=None) returns an envelope.
publish(event, data, *, topics=None) returns envelopes keyed by subscribed module.
FactSource(reader) calls reader(event, allowed_topics) only on a cache miss.
A lazy zero-argument data reader must be bound to the same authorized subject and
immutable input revision as event.digest, including the current comparison input.
The host must use fresh event IDs on reauthorization. Publish every committed
position of a project/run/task stream, from 1, including events with no listeners.
Each subscription waits for its own preceding position, including failed or denied
deliveries. Direct observe calls use separate per-module streams starting at 1
and do not require a subscription. Without events.read, a context reader receives
no event metadata. A valid user.stop on either route closes the entire instance.
The host verifies source provenance. EVENTS and make_event check vocabulary and shape.
"""
from extension_api.events import EVENTS, FactSource, TOPICS, make_event, migrate_state
from extension_api.runtime import Runtime

__all__ = ['Runtime','FactSource','EVENTS','TOPICS','make_event','migrate_state']

