// How a machine's file is made from src/rule.ts (build.mjs --machine makes one; the tests check that the
// source still comes out as the machine the site is built for). Changing anything here makes a new machine.
export const machineOptions = { entryPoints: ["src/rule.ts"], bundle: true, format: "iife", globalName: "M", minify: true, target: "es2020", charset: "ascii", legalComments: "none", logLevel: "warning", write: false };
