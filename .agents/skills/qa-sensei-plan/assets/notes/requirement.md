# Saved notes (synthetic example requirement)

- C-boot (story S-install): the packaged notes CLI installs offline and reports `notes-cli 1.0.0`.
- C-save (story S-save): saving a note returns its ID and the exact saved text.
- C-restart (feature F-persist): a saved note is readable with the same ID and text by a later
  process. Story checks alone do not prove this.
- C-sync (feature F-persist): notes sync to a second device. Not built for this release; deferring
  it needs a recorded decision.

Negative control: a build that keeps notes only in memory must fail C-restart while its save
command still exits 0.
