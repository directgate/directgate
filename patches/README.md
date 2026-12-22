# Patches to third-party sources

The agent builds its third-party libraries from the bundled submodules. Where one needs a fix that upstream has not
released yet, the fix lives here as a patch, and the build applies it to the submodule's checkout. The submodule
itself stays pinned to an upstream commit and is never committed to. Paths below are relative to the agent
repository.

| Directory   | Applied to                         | Patch                             | What it fixes                                                                                                                                                                                                                                                                                                                             | Upstream           |
|-------------|------------------------------------|-----------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------|
| `libjuice/` | `libdatachannel/deps/libjuice`     | `0001-follow-nat-rebinding.patch` | A NAT rebinding on the direct route: neither ICE agent followed the flow's move to a new outside port, and the data channel died about 13.6 s later with ICE still `connected` ([webrtc.md](../docs/webrtc.md#fallback)). Adds libjuice's `test/rebinding.c`. | not submitted yet  |

## How the build applies them

`cmake/patches.cmake` runs when the agent is configured, before `libdatachannel` is added. It applies each
`patches/<library>/*.patch`, in name order, with `git apply`:

- A patch that is already in the tree is left alone. Configuring again, or configuring a second build directory
  over the same checkout, changes nothing. Configures that run at the same time take turns under the lock
  `patches/<library>/.lock`, which git ignores.
- A patch that neither applies nor is in the tree stops the configure. The error names the patch and shows git's
  output. See [Updating a patch](#updating-a-patch).
- The configure depends on the patches and on the files they change. Editing a patch, or restoring the library to
  its original state, makes the next `cmake --build` configure and apply it again.
- `git` is required, but no repository is. git runs on an empty repository of the build's own,
  `CMakeFiles/directgate-patches.git` in the build directory, with the library as its work tree. It never looks
  for one from the library: in a copy of the checkout the submodules' `.git` files point at nothing, and a copy
  can sit inside some other repository. `GIT_DIR` and `GIT_WORK_TREE` from a git hook change nothing, and a
  checkout with CRLF line endings still matches.
- `USE_SYSTEM_JUICE` and `USE_NICE` are forced off, so a build never takes a system libjuice that lacks the fix.

The patch goes into the checkout itself. After the first configure, `git status` in the agent repository shows
`libdatachannel` with modified content, and `libdatachannel/deps/libjuice` shows the patch's changes. That is
expected. Do not commit them there: the patch file is what gets committed.

Every way the agent is built goes through that configure step:

| Build                                                   | What it configures                                                                                                                                                  |
|---------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `./build.sh`, `cmake -B build`, `tests/run-*.sh`, CI    | the agent checkout                                                                                                                                                  |
| `.deb` / `.rpm` (`pkg/apt`, `pkg/dnf`)                  | a copy of the checkout without `.git`, in the build image, which has git                                                                                           |
| Homebrew (`pkg/brew`)                                   | the public tarball, which carries `patches/`, with libdatachannel staged into it from upstream at the commit the agent pins (`agent_libdatachannel_commit`), pristine |
| Windows (`.github/workflows/windows.yml`)               | the checkout under MSYS2, where the workflow installs MSYS2's `git`                                                                                                  |

## What checks them

- `juice_rebinding_smoke` runs libjuice's own `test/rebinding.c`, which the patch adds, against the libjuice the
  agent links, in every test lane (smoke, sanitizers, valgrind and coverage). Unpatched, both of its cases fail.
- `patches_smoke` runs `cmake/patches.cmake` against copies of the files the patches change, taken back to the
  original. The copies cover a fresh tree, an already patched one, a CRLF checkout, a tree with changes of its own,
  a tree inside another repository, a copy whose `.git` points at nothing, a tree that is a repository of its own,
  git variables from a hook, no git, a held lock and two configures at once. It is a CMake script, labeled
  `script`, which the valgrind lane leaves out.
- `pkg/check.sh` applies the patches to the libjuice the agent pins, exactly as upstream has it (`git archive`). It
  also checks that the Homebrew build takes that libdatachannel commit and that the public tarball carries
  `patches/` without a lock file.

## Taking a patch out

```sh
cd libdatachannel/deps/libjuice
git apply -R --ignore-whitespace ../../../patches/libjuice/0001-follow-nat-rebinding.patch
```

With several patches, take them out in reverse order. The next configure applies them again.

This runs git in the submodule, so it needs the agent checkout. In a copy of it, where `libjuice/.git` points at
nothing, give git the build's repository instead:
`git --git-dir=<build>/CMakeFiles/directgate-patches.git --work-tree=. apply -R --ignore-whitespace ...`. Updating
a patch needs the checkout itself: the three-way merge takes the old libjuice from the submodule's repository.

## Updating a patch

Do this when libdatachannel is moved to another commit, which may bring another libjuice, or when the configure
stops with `... does not apply to ...`.

1. **Take the patches out** of the old checkout first, as above, so that moving the submodule does not run into
   local changes.
2. **Move libdatachannel** and its submodules:

   ```sh
   git -C libdatachannel fetch --tags
   git -C libdatachannel checkout <tag or commit>
   git -C libdatachannel submodule update --init --recursive
   ```

3. **See whether upstream has the fix.** Read `git -C libdatachannel/deps/libjuice log` since the old commit,
   and the code the patch changes. If upstream fixed the same thing, delete the patch and its row above. Adjust or
   drop `juice_rebinding_smoke` in `tests/CMakeLists.txt` if upstream's test is named differently or is missing.
   Then skip to step 6.
4. **Apply it with a three-way merge:**

   ```sh
   cd libdatachannel/deps/libjuice
   git apply --3way ../../../patches/libjuice/0001-follow-nat-rebinding.patch
   ```

   The patch is made with `--full-index`, and the old libjuice's objects are still in the submodule, so git can
   merge it and leave conflict markers only where upstream changed the same lines. Resolve them by hand. Keep the
   fix's intent as the patch's description states it, and write it in libjuice's own style (`.clang-format` in
   libjuice). `--3way` stages what it merges in libjuice's index: `git reset -q` unstages it again, leaving the
   changes in the working tree.
5. **Test the result.** Run libjuice's own suite, which includes `test/rebinding.c`:

   ```sh
   cmake -S libdatachannel/deps/libjuice -B /tmp/juice-tests && cmake --build /tmp/juice-tests -j
   (cd /tmp/juice-tests && ./tests)
   ```

   Then run the agent's lanes (`tests/run-smoke.sh`, `run-sanitizers.sh`, `run-valgrind.sh`), which run
   `juice_rebinding_smoke` and `patches_smoke`.
6. **Write the patch back** from the tree, keeping its description and updating its "Made against" line. Before
   that, check with `git status --short` that the only untracked files in libjuice are the ones the patch adds:

   ```sh
   cd libdatachannel/deps/libjuice
   P=../../../patches/libjuice/0001-follow-nat-rebinding.patch
   {
       sed '/^diff --git /,$d' "$P"
       git diff --no-color --no-ext-diff --full-index --src-prefix=a/ --dst-prefix=b/
       git ls-files --others --exclude-standard | while read -r f; do
           git diff --no-color --no-ext-diff --full-index --src-prefix=a/ --dst-prefix=b/ --no-index /dev/null "$f"
       done
   } > /tmp/patch.new && mv /tmp/patch.new "$P"
   ```

   The explicit prefixes and `--no-ext-diff` keep a local git configuration (`diff.noprefix`, an external diff
   tool) out of the file.
7. **Check it.** Run `pkg/check.sh` from the superproject and `ctest -R "patches_smoke|juice_rebinding_smoke"`
   in a configured build directory.
8. **Commit** `patches/` and the `libdatachannel` pointer in the agent repository, then the agent pointer in the
   superproject. Nothing is committed inside `libdatachannel` or `libjuice`.

## Adding a patch

Make the change in the library's checkout, test it as in step 5, and write it as in step 6 under the next number
(`0002-<what>.patch`). Start it with a description: what was wrong, what the patch does, and the upstream commit it
was made against. Add a row to the table above. Each patch is checked against the tree on its own, so two patches
in one directory must not change the same lines; extend the existing patch instead.
