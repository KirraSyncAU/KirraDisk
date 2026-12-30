# KirraDisk — agent download


**No KirraDisk agent exists in this repo yet — there is nothing to
download, and no placeholder binary is offered.** KirraDisk today
is the installed Linux app (disk/ZFS/Btrfs, health, imaging/clone);
it runs on the machine whose disks it manages.

When a KirraDisk/deployment agent ships (e.g. a Windows OEM/deploy
agent or a remote imaging agent), it will follow the Kirra agent
download standard (see KirraNAS `docs/agent-download-standard.md`):
an **Integrations → Agent download** section beside the token
panel listing the Windows EXE / MSI / BuildKit with version,
SHA-256 computed from the real built file, and install steps; no
binary committed to GitHub, downloadable from the portal only when
the real file is placed in `agent-downloads/`, otherwise
BuildKit/source + GitHub releases links. Windows media/drivers are
never redistributed.

Concept, idea and project management — Rasel Mahmud (founder). Developers: Ashi and Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
