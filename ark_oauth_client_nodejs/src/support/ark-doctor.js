#!/usr/bin/env node
// The executable npm installs as `ark-doctor`. The command itself is ./doctor.js.
import { main } from './doctor.js';

// The exit code is set, not forced: the process ends when its output has been written, which a
// pipe that reads slowly would otherwise cut short.
process.exitCode = await main(process.argv.slice(2));
