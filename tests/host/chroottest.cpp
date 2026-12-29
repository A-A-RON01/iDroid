// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of chroot(2) through the system calls that follow it: names, open directories and
// the working directory keep meaning the same files, attributes and descriptors name a file
// the same way, and a program inside the new root can be started.
//   scripts/test-host.sh
#include <sys/wait.h>

#include <string>

#include "../../kernel/diskimage.h"
#include "syscalls.h"

namespace {

constexpr uint64_t kCwd = static_cast<uint64_t>(-2);  // AT_FDCWD
uint64_t g_page;                                      // names at 0, answers at 0x1000, the rest above

std::string host(const char* name) { return std::string(path::root()) + name; }
void dir(const char* name) { mkdir(host(name).c_str(), 0755); }
void file(const char* name, const char* text, mode_t mode) {
  const std::string h = host(name);
  FILE* f = fopen(h.c_str(), "w");
  if (!f) {
    perror(h.c_str());
    exit(1);
  }
  fputs(text, f);
  fclose(f);
  chmod(h.c_str(), mode);
}

uint64_t name(const char* text) { return put_text(g_page, text); }
void expect_text(const char* what, const char* got, const char* want) {
  if (!strcmp(got, want)) return;
  printf("FAIL %s: %s, not %s\n", what, got, want);
  ++g_failures;
}

// Opens a file and gives the number, after checking which file it is.
int open_is(const char* what, uint64_t dirfd, const char* guest, const char* want) {
  const long long fd = result(call(B_openat, dirfd, name(guest), 0, 0));
  struct stat got{}, st{};
  if (fd < 0) {
    printf("FAIL %s: %lld\n", what, fd);
    ++g_failures;
    return -1;
  }
  stat(host(want).c_str(), &st);
  expect(what, fstat(static_cast<int>(fd), &got) == 0 && got.st_ino == st.st_ino && got.st_dev == st.st_dev, 1);
  return static_cast<int>(fd);
}
void fd_name(const char* what, int fd, const char* want) {
  constexpr uint64_t kGetPath = 50;
  expect(what, result(call(B_fcntl, static_cast<uint64_t>(fd), kGetPath, g_page + 0x1000)), 0);
  expect_text(what, reinterpret_cast<const char*>(g_page + 0x1000), want);
}
// ATTR_CMN_FULLPATH, by name or by descriptor.
void full_path(const char* what, const char* guest, int fd, const char* want) {
  const uint32_t list[6] = {5, 0x08000000u, 0, 0, 0, 0};
  memcpy(reinterpret_cast<void*>(g_page + 0x2000), list, sizeof list);
  const trap::Sys r = guest ? call(B_getattrlist, name(guest), g_page + 0x2000, g_page + 0x1000, 0x800, 0)
                            : call(B_fgetattrlist, static_cast<uint64_t>(fd), g_page + 0x2000, g_page + 0x1000, 0x800, 0);
  expect(what, result(r), 0);
  int32_t at;
  memcpy(&at, reinterpret_cast<void*>(g_page + 0x1004), sizeof at);
  expect_text(what, reinterpret_cast<const char*>(g_page + 0x1004 + at), want);
}

const char* g_image;  // the real name the exec under way must have
long long exec(const char* guest) {
  auto* argv = reinterpret_cast<uint64_t*>(g_page + 0x3000);
  argv[0] = put_text(g_page + 0x3800, "tool");
  argv[1] = 0;
  return result(call(B_execve, name(guest), g_page + 0x3000, g_page + 0x3008));
}

template <class F>
void in_child(const char* what, F run) {
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    g_failures = 0;
    run();
    fflush(stdout);
    _exit(g_failures != 0);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  expect(what, status, 0);
}

}  // namespace

// An exec that found its program and looks at the image (-Wl,--wrap in scripts/test-host.sh):
// there is none to start here.
extern "C" bool __wrap__ZN6idroid9diskimage9plan_execEPKcPKS2_RNS0_11ExecRequestE(const char* image,
                                                                                  const char* const*,
                                                                                  diskimage::ExecRequest&) {
  expect_text("the image of an exec", image, g_image ? g_image : "(none)");
  fflush(stdout);
  _exit(g_failures != 0);
}

int main() {
  start("chroottest");
  for (const char* d : {"/jail", "/jail/bin", "/jail/in", "/out", "/System", "/System/Library", "/System/Library/Fonts"})
    dir(d);
  file("/jail/in/file", "in", 0644);
  file("/out/file", "out", 0644);
  file("/out/tool", "tool", 0755);
  file("/jail/bin/tool", "tool", 0755);
  file("/jail/bin/plain", "plain", 0644);
  file("/jail/bin/script", "#!/bin/plain\n", 0755);
  g_page = guest_pages(0x4000);

  in_child("chroot", [] {
    const int out = open_is("a directory outside", kCwd, "/out", "/out");
    expect("chroot of a file", result(call(B_chroot, name("/out/file"))), -darwin::ENOTDIR_);
    expect("chroot", result(call(B_chroot, name("/jail"))), 0);

    open_is("an absolute name", kCwd, "/in/file", "/jail/in/file");
    expect("a name outside", result(call(B_open, name("/out/file"), 0, 0)), -darwin::ENOENT_);
    const int in = open_is("a directory", kCwd, "/in", "/jail/in");
    const int fd = open_is("a name under an open directory", static_cast<uint64_t>(in), "file", "/jail/in/file");
    open_is("a name above one", static_cast<uint64_t>(in), "../../in/file", "/jail/in/file");
    open_is("a name under a directory outside", static_cast<uint64_t>(out), "file", "/out/file");
    expect("fstatat", result(call(B_fstatat64, static_cast<uint64_t>(in), name("file"), g_page + 0x1000, 0)), 0);

    fd_name("the name of a file", fd, "/in/file");
    fd_name("the name of a directory", in, "/in");
    full_path("the full path by name", "/in/file", -1, "/in/file");
    full_path("the full path by descriptor", nullptr, fd, "/in/file");

    expect("fchdir", result(call(B_fchdir, static_cast<uint64_t>(in))), 0);
    open_is("a relative name", kCwd, "file", "/jail/in/file");
    expect_text("the working directory", path::process_cwd(), "/jail/in");
    expect("chdir", result(call(B_chdir, name("/"))), 0);
    open_is("a relative name from the root", kCwd, "in/file", "/jail/in/file");
  });

  // A sealed system directory's name is taken from its descriptor as it is.
  in_child("chroot into the system", [] {
    expect("chroot", result(call(B_chroot, name("/System"))), 0);
    const int fd = open_is("a system directory", kCwd, "/Library", "/System/Library");
    expect("fchdir", result(call(B_fchdir, static_cast<uint64_t>(fd))), 0);
    open_is("a relative name", kCwd, "Fonts", "/System/Library/Fonts");
  });

  in_child("execve", [] {
    expect("chroot", result(call(B_chroot, name("/jail"))), 0);
    // Its interpreter is there and may not be executed: the script itself has been read.
    expect("execve of a script", exec("/bin/script"), -darwin::EACCES_);
    g_image = "/jail/bin/tool";
    expect("execve came back", exec("/bin/tool"), 0);
  });
  in_child("execve from a directory outside", [] {
    expect("chdir", result(call(B_chdir, name("/out"))), 0);
    expect("chroot", result(call(B_chroot, name("/jail"))), 0);
    g_image = "/out/tool";
    expect("execve came back", exec("tool"), 0);
  });
  // posix_spawn(pid, path, desc, argv, envp), which looks at the program before it makes a process.
  in_child("posix_spawn", [] {
    expect("chroot", result(call(B_chroot, name("/jail"))), 0);
    memset(reinterpret_cast<void*>(g_page + 0x3000), 0, 16);
    expect("posix_spawn of a script",
           result(call(B_posix_spawn, g_page + 0x2000, name("/bin/script"), 0, g_page + 0x3000, g_page + 0x3000)),
           -darwin::EACCES_);
  });
  return finish();
}
