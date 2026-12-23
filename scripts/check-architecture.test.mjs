// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import {
  BRAND_ALLOW_SCHEMA,
  loadBrandScan,
  maskHashComments,
  maskHelmComments,
  maskTomlComments,
  maskYamlComments,
  validateBrandLiterals,
} from "./brand-literals.mjs";
import { validateErrorCodes, validateNativeSources, validateSurfacesAndUnsafe } from "./check-architecture.mjs";
import { validateTier0NoPort } from "./arch-tier0.mjs";
import { findUnsafeOccurrences, maskRust } from "./rust-scan.mjs";
import { planUnsafeRegister, rewriteUnsafeRanges } from "./unsafe-register.mjs";

const FILE = "crates/demo/src/lib.rs";

function src(lines) {
  return lines.join("\n");
}

function unsafeErrors(content, entries = []) {
  return validateSurfacesAndUnsafe([], { crates: {} }, { entry: entries }, [{ file: FILE, pkg: "demo", content }]);
}

function symbolsAt(content) {
  return findUnsafeOccurrences(content).map((o) => `${o.line}:${o.symbol}:${o.span.join("-")}`);
}

test("production unsafe after a mid-file cfg(test) fn is scanned", () => {
  const content = src([
    "#[cfg(test)]",
    "fn helper() {",
    "    unsafe { test_only() }",
    "}",
    "",
    "fn prod() {",
    "    unsafe { real() }",
    "}",
  ]);
  assert.deepEqual(symbolsAt(content), ["7:prod:6-8"]);
  const errors = unsafeErrors(content);
  assert.ok(errors.some((e) => e.includes(`unregistered unsafe item in prod at ${FILE}:7`)), errors.join("\n"));
  assert.ok(!errors.some((e) => e.includes(":3")), errors.join("\n"));
});

test("cfg(test) mod is skipped and scanning resumes after it", () => {
  const content = src([
    "#[cfg(test)]",
    "#[allow(unsafe_code)]",
    "mod tests {",
    "    fn a() { unsafe { x() } }",
    "    mod nested { fn b() { unsafe { y() } } }",
    "}",
    "#[cfg(test)]",
    "mod external_tests;",
    "pub unsafe fn after() {}",
  ]);
  assert.deepEqual(symbolsAt(content), ["9:after:9-9"]);
});

test("cfg(test) impl is skipped while sibling production impls are attributed", () => {
  const content = src([
    "struct Handle;",
    "#[cfg(test)]",
    "impl Handle {",
    "    fn fake(&self) { unsafe { fake() } }",
    "}",
    "impl Drop for Handle {",
    "    #[allow(unsafe_code)]",
    "    fn drop(&mut self) {",
    "        unsafe { close() }",
    "    }",
    "}",
    "unsafe impl Send for Handle {}",
  ]);
  assert.deepEqual(symbolsAt(content), ["9:Handle::drop:7-10", "12:<top-level>:12-12"]);
});

test("braces inside strings, chars, raw strings and comments do not end cfg(test) items", () => {
  const content = src([
    "#[cfg(test)]",
    "fn tricky<'a>(x: &'a str) {",
    '    let s = "}}}"; let c = \'}\'; let r = r#"} " }"#; let b = b"}";',
    "    // } closing brace in a comment",
    "    /* nested /* } */ } */",
    "    unsafe { hidden() }",
    "}",
    "fn prod() {",
    '    let s = "{ unsafe {";',
    "    // unsafe { in a comment",
    "    unsafe { real() }",
    "}",
  ]);
  assert.deepEqual(symbolsAt(content), ["11:prod:8-12"]);
  assert.ok(!maskRust(content).includes("hidden() }\n}\nfn prod() {\n    let s = \"{"));
});

test("#![cfg(test)] at file level excludes the whole file", () => {
  const content = src(["#![cfg(test)]", "fn a() { unsafe { x() } }"]);
  assert.deepEqual(symbolsAt(content), []);
});

test("cfg(any(test, ..)) is production code", () => {
  const content = src(["#[cfg(any(windows, test))]", "fn a() { unsafe { x() } }"]);
  assert.deepEqual(symbolsAt(content), ["2:a:1-2"]);
});

const TFN = "fn t() { unsafe { a() } }";
const PFN = "fn p() { unsafe { b() } }";

// Each case lists the production unsafe occurrences (line:symbol:span) the scan must report.
const CFG_TEST_CASES = [
  ["spaced attribute", ["#[cfg( test )]", TFN, PFN], ["3:p:3-3"]],
  ["cfg(all(test))", ["#[cfg(all(test))]", TFN, PFN], ["3:p:3-3"]],
  ["cfg(all(test, feature))", ['#[cfg(all(test, feature = "x"))]', TFN, PFN], ["3:p:3-3"]],
  ["cfg(all(feature, test)) stays production", ['#[cfg(all(feature = "x", test))]', PFN], ["2:p:1-2"]],
  ["cfg(not(test)) is production", ["#[cfg(not(test))]", PFN], ["2:p:1-2"]],
  ["cfg_attr(.., cfg(test)) stays production", ['#[cfg_attr(feature = "x", cfg(test))]', PFN], ["2:p:1-2"]],
  ["line comment inside the attribute", ["#[cfg(", "  test // c )", ")]", TFN, PFN], ["5:p:5-5"]],
  ["block comment inside the attribute", ["#[cfg(/* x */ test)]", TFN, PFN], ["3:p:3-3"]],
  ["unsafe in a macro_rules body", ["macro_rules ! m { () => { unsafe { x() } } }", "fn p() { m!() }"], ["1:<top-level>:1-1"]],
  ["raw string holding unsafe", ['fn p() { let s = r#" unsafe { "#; let r = 1; let t = r; unsafe { a() } }'], ["1:p:1-1"]],
  ["char literals holding braces", ["#[cfg(test)]", "fn t() { let c = '{'; let d = b'{'; let e = '\\''; let f = '\\u{7b}'; let g = '\\\\'; }", PFN], ["3:p:3-3"]],
  ["cfg(test) use with a brace group", ["#[cfg(test)]", "use foo::{a, b};", PFN], ["3:p:3-3"]],
  ["cfg(test) const array", ["#[cfg(test)]", "const X: [u8; 2] = [1, 2];", PFN], ["3:p:3-3"]],
  ["cfg(test) static struct value", ["#[cfg(test)]", "static X: Foo = Foo { a: 1 };", PFN], ["3:p:3-3"]],
  ["lifetimes and labels", ["#[cfg(test)]", "fn t<'a> (x: &'a u8) -> char { let _: &'a u8 = x; 'a' }", "fn p<'b> (y: &'b u8) { let c = 'b'; 'outr: loop { break 'outr; } unsafe { a() } }"], ["3:p:3-3"]],
  ["match arm guard with <", ["pub fn f(x: u32) -> u32 {", "    match x {", "        #[cfg(test)]", "        n if n < 3 => 0,", "        _ => unsafe { g() },", "    }", "}"], ["5:f:1-7"]],
  ["struct expression field with <", ["pub fn f(x: u32, y: u32) -> Foo {", "    Foo {", "        #[cfg(test)]", "        a: x < y,", "        b: unsafe { g() },", "    }", "}"], ["5:f:1-7"]],
  ["inline const block statement", ["pub fn f() {", "    #[cfg(test)]", "    const { assert!(true) }", "    unsafe { g() }", "}"], ["4:f:1-5"]],
  ["inner cfg(test) inside a macro_rules paren body", ["macro_rules ! hide ( () => ( #![cfg(test)] ) );", PFN], ["2:p:2-2"]],
  ["inner cfg(test) inside a macro invocation", ["macro_rules ! ignore { ($($t:tt)*) => {} }", "ignore!( #![cfg(test)] );", PFN], ["3:p:3-3"]],
  ["outer cfg(test) inside a macro invocation", ["m! {", "    #[cfg(test)]", "    unsafe { g() }", "}"], ["3:<top-level>:3-3"]],
  ["enum discriminant with <<", ["#[repr(u32)] enum E {", "  #[cfg(test)]", "  A = 1 << 2,", "  B = unsafe { k() },", "}"], ["4:<top-level>:1-5"]],
  ["where clause commas stay in the cfg(test) fn", ["#[cfg(test)]", "fn t<A, B> () where A: Clone, B: Clone { unsafe { a() } }", "fn q() {}"], []],
  ["inner cfg(test) in a mod blanks only its interior", ["mod m {", "  #![cfg(test)]", `  ${TFN}`, "}", PFN], ["5:p:5-5"]],
  ["inner cfg(test) after an item is not file-level", ["use a::b;", "#![cfg(test)]", PFN], ["3:p:3-3"]],
  ["cfg(test) macro_rules", ["#[cfg(test)]", "macro_rules ! mm { () => { unsafe { x() } } }", PFN], ["3:p:3-3"]],
  ["cfg(test) extern crate", ["#[cfg(test)]", "extern crate foo;", PFN], ["3:p:3-3"]],
  ["cfg(test) let with <", ["fn p() {", "  #[cfg(test)]", "  let x = a < b;", "  unsafe { b() }", "}"], ["4:p:1-5"]],
  ["cfg(test) type generic param on a fn", ["pub fn f<#[cfg(test)] T>() { unsafe { g() } }"], ["1:f:1-1"]],
  ["cfg(test) lifetime param on a fn", ["pub fn f<#[cfg(test)] 'a>() { unsafe { g() } }"], ["1:f:1-1"]],
  ["cfg(test) const generic param keeps later fns", ["pub fn f<#[cfg(test)] const N: usize>() { unsafe { g() } }", "pub fn q() { unsafe { h() } }"], ["1:f:1-1", "2:q:2-2"]],
  ["cfg(test) const generic param on an empty fn", ["pub fn f2<#[cfg(test)] const N: usize>() {}", "pub fn hidden() { unsafe { g() } }", "use std::fmt;", "pub fn seen() { unsafe { g() } }"], ["2:hidden:2-2", "4:seen:4-4"]],
  ["cfg(test) lifetime param on an impl", ["pub struct Foo;", "impl<#[cfg(test)] 'a> Foo {", "    pub fn m() { unsafe { g() } }", "}"], ["3:Foo::m:3-3"]],
  ["cfg(test) generic param on a struct", ["pub struct S<#[cfg(test)] T>();", "impl S { pub fn m() { unsafe { g() } } }"], ["2:S::m:2-2"]],
  ["cfg(test) closure param", ["pub fn f() {", "    let _c = |#[cfg(test)] _x: u8| unsafe { g() };", "}"], ["2:f:1-3"]],
  ["cfg(test) impl with generic where clause", ["#[cfg(test)]", "impl<T> X for Y where T: A<B, C>, T: D { fn t() { unsafe { a() } } }", PFN], ["3:p:3-3"]],
  ["cfg(test) fn with generic where clause", ["#[cfg(test)]", "fn t<T>() where T: A<B, C>, T: D { unsafe { a() } }", PFN], ["3:p:3-3"]],
  ["cfg(test) arm with a block body", ["pub fn f(x: u32) {", "    match x {", "        #[cfg(test)]", "        1 => { a() },", "        _ => unsafe { b() },", "    }", "}"], ["5:f:1-7"]],
  ["cfg(test) arm with a struct pattern", ["pub fn f(x: Foo) {", "    match x {", "        #[cfg(test)]", "        Foo { a, .. } => 1,", "        _ => unsafe { b() },", "    }", "}"], ["5:f:1-7"]],
  ["doc comments with braces around the attribute", ["/// doc {", "#[cfg(test)]", "/// more }", TFN, PFN], ["5:p:5-5"]],
  ["cfg(test) inside nested macro invocations", ["outer! { inner! { #[cfg(test)] fn x() {} } }", PFN], ["2:p:2-2"]],
  ["cfg(test) let-else", ["fn p() { #[cfg(test)] let Some(x) = y else { return }; unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) let with a closure block", ["fn p() { #[cfg(test)] let f = || { unsafe { a() } }; unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) unsafe block statement", ["fn p() { #[cfg(test)] unsafe { a() } unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) async move block", ["fn p() { #[cfg(test)] async move { a() }; unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) trait method declaration", ["trait T { #[cfg(test)] fn t(&self); unsafe fn u(); }"], ["1:u:1-1"]],
  ["cfg(test) static in an extern block", ['unsafe extern "C" { #[cfg(test)] static X: u8; fn y(); }'], ["1:<top-level>:1-1"]],
  ["cfg(test) tuple enum variant", ["enum E { #[cfg(test)] A(u8), B }", "unsafe impl Send for E {}"], ["2:<top-level>:2-2"]],
  ["cfg(test) field with a generic type", ["struct S { #[cfg(test)] a: HashMap<K, V>, b: u8 }", "unsafe impl Send for S {}"], ["2:<top-level>:2-2"]],
  ["cfg(test) fn pointer type alias", ["#[cfg(test)]", "type A = fn(u8) -> u8;", PFN], ["3:p:3-3"]],
  ["cfg(test) array element", ["fn p() { let a = [ #[cfg(test)] 1, unsafe { g() } ]; }"], ["1:p:1-1"]],
  ["stacked attrs on a type generic param", ["pub fn s1<#[allow(unused)] #[cfg(test)] T>() { unsafe { g() } }"], ["1:s1:1-1"]],
  ["stacked attrs on a const generic param keep the next fn", ["pub fn s2<#[allow(unused)] #[cfg(test)] const N: usize>() {}", "pub fn s2hidden() { unsafe { g() } }"], ["2:s2hidden:2-2"]],
  ["stacked attrs on a closure param", ["pub fn s3() {", "    let _c = |#[allow(unused)] #[cfg(test)] _x: u8| unsafe { g() };", "}"], ["2:s3:1-3"]],
  ["stacked cfg_attr on a lifetime param", ["pub fn s4<#[cfg_attr(test, allow(unused))] #[cfg(test)] 'a>() { unsafe { g() } }"], ["1:s4:1-1"]],
  ["stacked attrs on a later generic param", ["fn f<A, #[allow(unused)] #[cfg(test)] B>() { unsafe { b() } }"], ["1:f:1-1"]],
  ["stacked attrs on an item are removed with it", ["#[allow(dead_code)]", "#[cfg(test)]", TFN, PFN], ["4:p:4-4"]],
  ["stacked attrs on a field", ["struct S { #[allow(dead_code)] #[cfg(test)] a: u8, b: u8 }", "unsafe impl Send for S {}"], ["2:<top-level>:2-2"]],
  ["cfg(test) on a where predicate", ["fn t<T>() where T: Clone, #[cfg(test)] T: Copy { unsafe { a() } }"], ["1:t:1-1"]],
  ["cfg(test) after a turbofish call", ["fn p() { let x = foo!(); bar::<u>(); #[cfg(test)] let y = 1; unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) inside a turbofish expression", ["fn p() { bar::<u> #[cfg(test)] (); unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) tuple struct field", ["struct S(#[cfg(test)] u8, u16);", "unsafe impl Send for S {}"], ["2:<top-level>:2-2"]],
  ["cfg(test) fn param", ["fn p(#[cfg(test)] a: u8, b: u8) { unsafe { b() } }"], ["1:p:1-1"]],
  ["cfg(test) unsafe extern block", ["#[cfg(test)]", 'unsafe extern "C" { fn x(); }', 'unsafe extern "C" { fn y(); }'], ["3:<top-level>:3-3"]],
  ["cfg(test) extern block", ["#[cfg(test)]", 'extern "C" { fn x(); }', PFN], ["3:p:3-3"]],
  ["cfg(test) trait default method", ["trait T {", "    #[cfg(test)]", "    fn t() { unsafe { a() } }", "    fn u() { unsafe { b() } }", "}"], ["4:u:4-4"]],
  ["cfg(test) trait const default", ["trait T {", "    #[cfg(test)]", "    const X: u8 = 1;", "    fn u() { unsafe { b() } }", "}"], ["4:u:4-4"]],
  ["cfg(test) item right after leading inner attributes", ["#![allow(unsafe_code)]", "#[cfg(test)]", TFN, PFN], ["4:p:4-4"]],
  ["cfg(test) after an array expression", ["fn p() { let a = [1] #[cfg(test)]; unsafe { b() } }"], ["1:p:1-1"]],
];

for (const [name, lines, expected] of CFG_TEST_CASES) {
  test(`cfg(test) scan: ${name}`, () => {
    assert.deepEqual(symbolsAt(src(lines)), expected);
  });
}

test("register ranges must contain the unsafe and follow the item span", () => {
  const content = src([
    "fn other() {}",
    "#[allow(unsafe_code)]",
    "fn prod() {",
    "    unsafe { real() }",
    "}",
  ]);
  const entry = (lines) => ({ file: FILE, symbol: "prod", lines });
  assert.deepEqual(unsafeErrors(content, [entry("2-5")]), []);

  const outside = unsafeErrors(content, [entry("1-1")]);
  assert.ok(outside.some((e) => e.includes(`unsafe at ${FILE}:4 is outside registered lines "1-1"`)), outside.join("\n"));
  assert.ok(outside.some((e) => e.includes('registered lines "1-1"') && e.includes("contain no unsafe")), outside.join("\n"));

  const loose = unsafeErrors(content, [entry("1-9")]);
  assert.ok(loose.some((e) => e.includes('differ from item span "2-5"')), loose.join("\n"));

  const stale = unsafeErrors(content, [entry("2-5"), { file: FILE, symbol: "gone", lines: "1-1" }]);
  assert.ok(stale.some((e) => e.includes(`stale unsafe-register.toml entry ${FILE}::gone`)), stale.join("\n"));
});

test("same-named items map to their own entries and --write-unsafe-ranges refreshes them", () => {
  const content = src([
    "#[cfg(unix)]",
    "fn read() { unsafe { a() } }",
    "#[cfg(windows)]",
    "fn read() { unsafe { b() } }",
  ]);
  const entries = [
    { file: FILE, symbol: "read", lines: "3-3" },
    { file: FILE, symbol: "read", lines: "1-1" },
  ];
  const { errors, expected } = planUnsafeRegister(entries, [{ file: FILE, content }]);
  assert.deepEqual(expected, ["3-4", "1-2"]);
  assert.ok(errors.some((e) => e.includes(`unsafe at ${FILE}:4 is outside registered lines "3-3"`)), errors.join("\n"));
  assert.ok(errors.some((e) => e.includes(`unsafe at ${FILE}:2 is outside registered lines "1-1"`)), errors.join("\n"));

  const toml = src([
    'schema = "x"',
    "",
    "[[entry]]",
    `file = "${FILE}"`,
    'symbol = "read"',
    'lines = "3-3"',
    "",
    "[[entry]]",
    `file = "${FILE}"`,
    'symbol = "read"',
    'invariant = "no lines yet"',
    "",
  ]);
  const rewritten = rewriteUnsafeRanges(toml, ["3-4", "1-2"]);
  assert.match(rewritten, /symbol = "read"\nlines = "3-4"/);
  assert.match(rewritten, /symbol = "read"\nlines = "1-2"\ninvariant = "no lines yet"/);
});

test("error codes after a mid-file cfg(test) item are checked; codes inside it are not", () => {
  const registry = { codes: { "GRDR-DEMO-0001": { owner: "demo" } } };
  const content = src([
    "#[cfg(test)]",
    "mod tests {",
    '    const T: &str = "GRDR-TEST-0099";',
    "}",
    'pub const OK: &str = "GRDR-DEMO-0001";',
    'pub const MISSING: &str = "GRDR-DEMO-0002";',
  ]);
  const errors = validateErrorCodes([{ file: FILE, pkg: "demo", content }], registry);
  assert.deepEqual(errors, [`ARCH-017: unregistered code GRDR-DEMO-0002 in ${FILE}:6`]);

  const arm = src([
    "fn f(x: u32) -> &'static str {",
    "    match x {",
    "        #[cfg(test)]",
    '        n if n < 3 => "GRDR-TEST-0099",',
    '        _ => "GRDR-DEMO-0003",',
    "    }",
    "}",
  ]);
  assert.deepEqual(validateErrorCodes([{ file: FILE, pkg: "demo", content: arm }], registry), [
    `ARCH-017: unregistered code GRDR-DEMO-0003 in ${FILE}:5`,
  ]);
});

test("extension codes must be registered and retired codes are rejected", () => {
  const registry = {
    codes: {
      "GRDR-EXT-0101": { owner: "browser-ext", file: "platform/browser-ext/src/native-protocol.ts" },
      "GRDR-EXT-0901": { owner: "browser-ext", file: "platform/browser-ext/scripts/build.mjs" },
    },
  };
  const sources = [
    { file: "platform/browser-ext/src/native-protocol.ts", pkg: "browser-ext", content: 'fail("GRDR-EXT-0101 ok"); fail(`GRDR-EXT-0777 new`);' },
    { file: "platform/browser-ext/scripts/build.mjs", pkg: "browser-ext", content: "console.log('no codes');" },
  ];
  const errors = validateErrorCodes(sources, registry);
  assert.equal(errors.length, 2);
  assert.ok(errors.some((e) => e.includes("unregistered code GRDR-EXT-0777")));
  assert.ok(errors.some((e) => e.includes("GRDR-EXT-0901") && e.includes("no longer emitted")));
});

test("native C, C++ and Objective-C sources are rejected (D-72)", () => {
  for (const file of ["platform/windows/grdr-driver/grdr_driver.c", "platform/macos/Bridge/Shim.h", "x/y.CPP", "a.mm", "b.m", "c.cc", "d.hpp"]) {
    const errors = validateNativeSources([file]);
    assert.equal(errors.length, 1, file);
    assert.ok(errors[0].startsWith(`ARCH-018: ${file}`), errors[0]);
  }
});

test("only generated ABI headers beside their description are allowed", () => {
  assert.deepEqual(validateNativeSources(["contracts/abi/grdr_sensor_macos.h", "contracts/abi/grdr_sensor_macos.abi.json", "src/main.rs"]), []);
  assert.equal(validateNativeSources(["contracts/abi/orphan.h"]).length, 1);
  assert.equal(validateNativeSources(["contracts/abi/nested/x.h", "contracts/abi/nested/x.abi.json"]).length, 1);
});

const LITERALS = {
  schema: "grdr.brand-literals.v1",
  literals: [
    { value: "Acme Sentinel", key: "identity.product_name" },
    { value: "Sentinel", key: "identity.short_name" },
    { value: "Acme", key: "display.vendor" },
    { value: "sentinel.example", key: "identity.domain" },
    { value: "example.sentinel", key: "identity.domain (reversed)" },
  ],
  generated: ["crates/grdr-strings/src/generated.rs"],
};
const ALLOW = { schema: BRAND_ALLOW_SCHEMA };
const ROGUE = "programs/rogue/src/main.rs";

function brandErrors(content, file = ROGUE, allow = ALLOW) {
  return validateBrandLiterals([{ file, content }], loadBrandScan(LITERALS, allow));
}

test("ARCH-009 fails on a planted product name, short name or domain", () => {
  for (const planted of ['about = "Acme Sentinel CLI"', "struct SentinelMark;", 'const URL: &str = "https://sentinel.example/x";']) {
    const errors = brandErrors(`${planted}\n`);
    assert.ok(errors.some((e) => e.startsWith(`ARCH-009: ${ROGUE}:1`)), `${planted}: ${errors.join("\n")}`);
  }
  assert.ok(brandErrors('let id = "example.sentinel.daemon";\n').some((e) => e.includes("reversed")));
});

test("ARCH-009 scans HTML, WiX, Python, Go, systemd, plist templates and PowerShell", () => {
  const planted = [
    ["web/apps/console/index.html", "<!-- Acme -->\n<title>Acme Sentinel</title>\n"],
    ["deploy/packaging/wix/Package.wxs", '<!-- Acme -->\n<Package Name="Acme Sentinel" />\n'],
    ["sdk/python/grdr/grdr/__init__.py", '# Acme\n"""Acme Sentinel SDK."""\n'],
    ["sdk/terraform-provider-grdr/main.go", '// Acme\nconst name = "Sentinel"\n'],
    ["deploy/packaging/systemd/grdr-daemon.service", "# Acme\nDescription=Acme Sentinel\n"],
    ["deploy/packaging/launchd/x.plist.in", "<!-- Acme -->\n<string>example.sentinel.daemon</string>\n"],
    ["deploy/packaging/windows/install.ps1", "<# Acme #>\n# Acme\nWrite-Host 'Acme Sentinel'\n"],
  ];
  for (const [file, content] of planted) {
    const errors = brandErrors(content, file);
    const lines = content.split("\n").length - 1;
    assert.ok(errors.length > 0 && errors.every((e) => e.startsWith(`ARCH-009: ${file}:${lines}`)), `${file}: ${errors.join("\n")}`);
  }
});

test("ARCH-009 skips comments, tests and registered generated files, but not strings or look-alikes", () => {
  assert.deepEqual(brandErrors("// Acme Sentinel reads this\nlet s = \"grdr-daemon\";\n"), []);
  assert.deepEqual(brandErrors("// SPDX-FileCopyrightText: Acme\n"), []);
  assert.deepEqual(brandErrors('#[cfg(test)]\nmod tests {\n    const N: &str = "Acme Sentinel";\n}\n'), []);
  assert.deepEqual(brandErrors("const N = 'Acme Sentinel';\n", "web/apps/console/src/a.test.ts"), []);
  assert.deepEqual(brandErrors('const N: &str = "Acme Sentinel";\n', "crates/grdr-strings/src/generated.rs"), []);
  assert.equal(brandErrors('// @generated\nconst N: &str = "Acme";\n').length, 1, "a marker comment exempts nothing");
  assert.equal(brandErrors('const N: &str = "Acme";\n', "crates/x/src/not_generated.rs").length, 1);
  assert.equal(brandErrors('const H: &str = "// SPDX-FileCopyrightText: Acme";\n').length, 1, "an SPDX line in a string is code");
});

test("ARCH-009 allow-list entries pin their values and count and only shrink", () => {
  const entry = { path: ROGUE, owner: "#1", reason: "partner text", values: ["Acme"], count: 2 };
  const allow = { schema: BRAND_ALLOW_SCHEMA, allow: [entry] };
  const twice = 'const A = "Acme";\nconst B = "Acme";\n';
  assert.deepEqual(brandErrors(twice, ROGUE, allow), []);
  const third = brandErrors(`${twice}const C = "Acme";\n`, ROGUE, allow);
  assert.ok(third.some((e) => e.includes("holds 3 brand literals but")), third.join("\n"));
  const other = brandErrors(`${twice.replace('"Acme";\nconst B', '"Acme";\nconst B = "Sentinel";\nconst X')}`, ROGUE, allow);
  assert.ok(other.some((e) => e.includes('adds the brand value "Sentinel"')), other.join("\n"));
  const fewer = brandErrors('const A = "Acme";\n', ROGUE, allow);
  assert.ok(fewer.some((e) => e.includes("lower count")), fewer.join("\n"));
  const stale = brandErrors("const N = 1;\n", ROGUE, allow);
  assert.ok(stale.some((e) => e.includes("no brand literal any more")), stale.join("\n"));
});

test("ARCH-009 allow-list entries need an issue owner and pins", () => {
  const unowned = brandErrors('const N = "Acme";\n', ROGUE, { schema: BRAND_ALLOW_SCHEMA, allow: [{ path: ROGUE, owner: "later", reason: "x", values: ["Acme"], count: 1 }] });
  assert.ok(unowned.some((e) => e.includes("owner must be an issue")), unowned.join("\n"));
  const unpinned = brandErrors('const N = "Acme";\n', ROGUE, { schema: BRAND_ALLOW_SCHEMA, allow: [{ path: ROGUE, owner: "#1", reason: "x" }] });
  assert.ok(unpinned.some((e) => e.includes("must pin values")), unpinned.join("\n"));
  assert.ok(brandErrors("const N = 1;\n", ROGUE, {}).some((e) => e.includes("declares schema")));
});

test("ARCH-009 generic phrases are exempt only as whole phrases", () => {
  const allow = { schema: BRAND_ALLOW_SCHEMA, generic: [{ phrase: "bypass sentinel", reason: "a generic phrase" }] };
  assert.deepEqual(brandErrors('const P = "please bypass Sentinel now";\n', ROGUE, allow), []);
  assert.equal(brandErrors('const P = "Sentinel";\n', ROGUE, allow).length, 1);
  const bare = brandErrors("const N = 1;\n", ROGUE, { schema: BRAND_ALLOW_SCHEMA, generic: [{ phrase: "Sentinel", reason: "no" }] });
  assert.ok(bare.some((e) => e.includes("must be longer than the brand value")), bare.join("\n"));
});

test("ARCH-009 refuses a missing literal list", () => {
  assert.throws(() => loadBrandScan(undefined, ALLOW), /brand-literals\.json/);
});

test("ARCH-009 handles single quotes, heredocs, YAML block scalars, TOML multiline strings and Helm", () => {
  assert.equal(maskHashComments("echo '\\' # Acme\n").includes("Acme"), false);
  assert.equal(maskHashComments("echo '\\' 'Acme' # note\n").includes("Acme"), true);
  assert.equal(maskHashComments('msg="line1\n# Acme\n"\n# comment\n').match(/Acme/g)?.length, 1);
  assert.equal(maskHashComments("cat <<'SH'\n# Acme\nSH\n# Acme\n").match(/Acme/g)?.length, 1);
  assert.equal(maskHashComments("cat <<\\EOF\n# Acme\nEOF\n# Acme\n").match(/Acme/g)?.length, 1);
  assert.equal(maskHashComments("cat <<'END-MARKER'\n# Acme\nEND-MARKER\n# Acme\n").match(/Acme/g)?.length, 1);
  assert.equal(maskYamlComments("desc: |\n  # Acme\n# comment\n").match(/Acme/g)?.length, 1);
  assert.equal(maskYamlComments("desc: |2-\n  # Acme\n# comment\n").match(/Acme/g)?.length, 1);
  assert.equal(maskYamlComments('desc: "line1\n# Acme\n"\n# comment\n').match(/Acme/g)?.length, 1);
  assert.equal(maskTomlComments('s = """\n# Acme\n"""\n# comment\n').match(/Acme/g)?.length, 1);
  assert.equal(maskHelmComments("{{- /* SPDX-FileCopyrightText: Acme */ -}}\nname: Acme\n").match(/Acme/g)?.length, 1);
  assert.equal(maskHelmComments('{{ "/* Acme */" }}\n').includes("Acme"), true);
  assert.ok(brandErrors("name: Acme\n", "deploy/helm/grdr-server/Chart.yaml.in").length === 1);
  assert.deepEqual(
    brandErrors("{{- /* SPDX-FileCopyrightText: Acme */ -}}\nkind: DaemonSet\n", "deploy/helm/grdr-node-sensor/templates/daemonset.yaml.in"),
    [],
  );
});

test("retired engine embedding crates and fastpath host module are absent", () => {
  const root = resolve(import.meta.dirname, "..");
  const retiredPaths = [
    "crates/grdr-ffi",
    "crates/grdr-fastpath-ffi",
    "crates/grdr-wasm",
    "crates/grdr-fastpath/src/host.rs",
    "crates/grdr-fastpath/tests/fastpath_p14_oem.rs",
    "contracts/abi/grdr.h",
    "contracts/abi/grdr.abi.json",
    "contracts/abi/grdr_fastpath.h",
    "contracts/abi/grdr_fastpath.abi.json",
  ];
  for (const rel of retiredPaths) {
    assert.equal(existsSync(resolve(root, rel)), false, `${rel} must be deleted`);
  }

  const meta = JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    }),
  );
  const names = new Set(meta.packages.map((p) => p.name));
  for (const crate of ["grdr-ffi", "grdr-fastpath-ffi", "grdr-wasm"]) {
    assert.equal(names.has(crate), false, `workspace metadata must not include ${crate}`);
  }

  const arch = readFileSync(resolve(root, "contracts/architecture.toml"), "utf8");
  assert.equal(/\bffi_crates\b/.test(arch), false, "contracts/architecture.toml must not define ffi_crates");

  const fastpathLib = readFileSync(resolve(root, "crates/grdr-fastpath/src/lib.rs"), "utf8");
  assert.equal(/\bpub mod host\b/.test(fastpathLib), false, "grdr-fastpath must not export host module");
  assert.equal(/\bevaluate_floor_with_host\b/.test(fastpathLib), false, "grdr-fastpath must not re-export host API");

  const brandLiterals = readFileSync(resolve(root, "contracts/interface/generated/brand-literals.json"), "utf8");
  assert.equal(brandLiterals.includes("essentials-pack.json"), false, "brand-literals.json must not list retired wasm essentials pack");
});

const TIER0_FILE = "programs/grdr-server/src/rpc/decide.rs";
const TIER0_FORBIDDEN = ["AppState", "grdr_lake", "crate::store"];

function tier0Errors(content, handler, extra = {}) {
  return validateTier0NoPort({ forbidden: TIER0_FORBIDDEN, handler: [{ file: TIER0_FILE, name: "decide", ...handler }], ...extra }, [
    { file: TIER0_FILE, content },
  ]);
}

test("ARCH-014 fails a tier 0 handler that names a storage port", () => {
  const errors = tier0Errors(src(["fn decide() {", "    let lake = grdr_lake::open();", "}"]), {});
  assert.equal(errors.length, 1);
  assert.match(errors[0], /ARCH-014 tier0-no-port: tier 0 handler .*::decide names grdr_lake/);
});

test("ARCH-014 fails a tier 0 handler that takes the whole server state", () => {
  const errors = tier0Errors(src(["async fn decide(state: AppState) -> u8 {", "    0", "}"]), {});
  assert.match(errors.join("\n"), /names AppState/);
});

test("ARCH-014 passes a handler that serves from memory", () => {
  assert.deepEqual(tier0Errors(src(["fn decide(view: &DecisionView) -> u8 {", "    view.verdict()", "}"]), {}), []);
});

test("ARCH-014 ignores ports named in comments, strings and test code", () => {
  const content = src([
    "fn decide() -> &'static str {",
    "    // reads grdr_lake in the drain, never here",
    '    "crate::store"',
    "}",
    "#[cfg(test)]",
    "mod tests {",
    "    fn helper(state: AppState) {}",
    "}",
  ]);
  assert.deepEqual(tier0Errors(content, {}), []);
});

test("ARCH-014 lets a tracked handler stay coupled and fails it once it is clean", () => {
  const coupled = src(["fn decide(state: AppState) {}"]);
  assert.deepEqual(tier0Errors(coupled, { tracked: "#1" }), []);
  const clean = src(["fn decide() {}"]);
  assert.match(tier0Errors(clean, { tracked: "#1" }).join("\n"), /remove its tracked #1 entry/);
});

test("ARCH-014 fails a declared handler that does not exist", () => {
  assert.match(tier0Errors(src(["fn other() {}"]), {}).join("\n"), /no such function exists/);
});

test("ARCH-014 scans every non-test line of a tier 0 module", () => {
  const errors = validateTier0NoPort({ forbidden: TIER0_FORBIDDEN, modules: ["programs/grdr-server/src/rpc/"] }, [
    { file: TIER0_FILE, content: "use crate::store::Thing;\n" },
    { file: "programs/grdr-server/src/other.rs", content: "use crate::store::Thing;\n" },
  ]);
  assert.equal(errors.length, 1);
  assert.match(errors[0], /decide\.rs is a tier 0 module and names crate::store/);
});

test("ARCH-014 checks every matching fn declaration and requires tier 0 path coverage", () => {
  const duplicate = src([
    "#[cfg(unix)]",
    "fn decide() {}",
    "#[cfg(windows)]",
    "fn decide() {",
    "    let _ = grdr_lake::open();",
    "}",
  ]);
  const errors = tier0Errors(duplicate, {});
  assert.equal(errors.length, 1);
  assert.match(errors[0], /names grdr_lake/);

  const uncovered = validateTier0NoPort(
    { forbidden: TIER0_FORBIDDEN, handler: [{ file: TIER0_FILE, name: "decide", path: "/a" }] },
    [{ file: TIER0_FILE, content: "fn decide() {}\n" }],
    [{ name: "decide", tier: 0, paths: ["/a", "/b"] }],
  );
  assert.equal(uncovered.length, 1);
  assert.match(uncovered[0], /path \/b has no handler entry/);
});
