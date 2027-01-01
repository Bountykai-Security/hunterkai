// ES imports: default, named with aliases, namespace, side effect, mixed, node: prefix.
import express from "express";
import { readFile, writeFile as write } from "node:fs/promises";
import * as path from "path";
import "./polyfills.js";
import React, { useState } from "react";
import def, * as all from "./mod";
import { default as other } from "./other";
const app = express();
app.listen(readFile, write, path.sep, React, useState, def, all, other);
