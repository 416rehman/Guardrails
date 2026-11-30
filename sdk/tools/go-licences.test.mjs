// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { classifyLicence } from "./go-licences.mjs";

test("allowed licence texts are recognised", () => {
  assert.equal(classifyLicence("Mozilla Public License, version 2.0\n1. Definitions"), "MPL-2.0");
  assert.equal(classifyLicence("Apache License\nVersion 2.0, January 2004"), "Apache-2.0");
  assert.equal(
    classifyLicence(
      "Permission is hereby granted, free of charge, to any person.\nThe above copyright notice and this permission notice shall be included",
    ),
    "MIT",
  );
  assert.equal(
    classifyLicence(
      "Redistribution and use in source and binary forms.\nNeither the name of X nor the names of its contributors",
    ),
    "BSD-3-Clause",
  );
});

test("copyleft and unknown texts are not accepted", () => {
  assert.equal(classifyLicence("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007"), null);
  assert.equal(classifyLicence("GNU AFFERO GENERAL PUBLIC LICENSE Version 3"), null);
  assert.equal(classifyLicence("all rights reserved"), null);
});
