# Native ntfy fixture checks

From the repository root, `bash qualification/proposals/ntfy/check-candidate.sh` exercises the guest commissioning policy, scoped subscriber/publisher grants and observation helpers against disposable fixtures. It uses committed source, Python with SQLite, bash, Git and Linux user, mount and network namespaces with subordinate ID mappings.

These offline checks do not boot an image, deliver a notification or establish that a client can read a topic. The [archived ntfy guest selection](../../journeys/ntfy/legacy-selection.json) and the corresponding graph and guest sources define the configuration being tested.
