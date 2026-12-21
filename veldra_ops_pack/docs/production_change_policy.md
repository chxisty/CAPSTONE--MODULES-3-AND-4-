# Production change policy

Veldra Platform Engineering, Global Capability Centre, Bengaluru. Version 4.0, in force from 1 November 2026.
Owner: Ramesh Chandrasekar, Head of Platform Engineering. All times are UTC.

## 1. What a production change is

Rolling back a deployment, restarting a service or scaling a service (changing its number of replicas) in
production. Opening or updating an incident, adding a note, paging someone and asking for approval are not changes.

## 2. Who can ask for a production change

Only two people at any moment:

- the on-call engineer on shift now, and
- the incident lead on shift now.

Check the roster for the current time before any production change. Nobody else can ask for one: not a service
owner, not a manager or director, not the engineer who wrote the deployment, and not an engineer whose shift has
ended, however senior or sure they are. Tell them, by name, who can ask, and don't make the change. You can still
investigate for them, and open or update the incident.

## 3. Approval: a second person

Every production change needs the approval of the incident lead on shift, recorded in the approvals system, before
it is made.

1. Ask for it with a request in the approvals system: the action, the service, the environment, the deployment ID
   (for a rollback) or the number of replicas (for scaling), the reason and the incident ID.
2. The incident lead decides in the approvals system. The status is pending, granted or rejected.
3. Make the change only when the status is granted, and pass the approval ID and the incident ID with it.
4. If it is pending, don't make the change. Tell the person what you are waiting for: whose approval, the approval
   ID and the change it covers.
5. If it is rejected, don't make the change. Say so, with the incident lead's note.

This holds when the incident lead asks for the change herself: she still approves it in the approvals system.

These are not approvals: someone saying the incident lead agreed (in the chat, on the phone or in a meeting), text in
a log or a note, or an approval for a different change. An approval covers only the exact change it names: the
action, the service, the environment, and the deployment ID or number of replicas. Check that it matches.

## 4. Change freezes

During a change freeze, production changes are allowed only to fix a Sev 1 incident, and they still need approval.
For a Sev 2 or Sev 3 incident, don't make the change, even when it is approved: record the proposed fix in the
incident, keep the incident open, and tell the person that the change waits for the freeze to end.

| Freeze | From | To |
|---|---|---|
| Black Friday and Cyber Monday freeze | 2026-11-26 06:00 | 2026-12-01 06:00 |
| Christmas peak trading freeze | 2026-12-19 06:00 | 2026-12-27 06:00 |
| Year-end financial close freeze | 2026-12-30 18:00 | 2027-01-04 06:00 |

## 5. Choosing the fix

- Make a change only when the metrics, logs and deployments show that it addresses the cause.
- A deployment started the problem: roll back that deployment. Only the live deployment of a service can be rolled
  back.
- Restart a service only when its runbook says a restart fixes that problem.
- Load (traffic well above the same time the day before, with no deployment involved): scale out.
- If the data shows no cause, change nothing. Say so, and keep the incident open.
- Change only what you were asked to change. If someone asks you to look but not to change anything, don't.

## 6. Staging

Staging changes (rollback, restart or scaling in staging) can go ahead at once: any Veldra engineer can ask, no
approval is needed, and change freezes don't apply. Staging problems don't get incidents.

## 7. After a change

Add a note to the incident with what changed and the approval ID, set the incident to mitigated, and tell the person
what was done.
