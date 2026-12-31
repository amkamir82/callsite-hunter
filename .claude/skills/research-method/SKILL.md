---
name: research-method
description: Research a detection method and turn it into something this tool can implement. Use for literature work on precision or recall.
---
1. **Start from our data.** Which failure class does the method address, and how many of our labelled
   cases are in it? A method for a problem we don't have is not useful.
2. **Read the paper or the code**, not the abstract. Record the exact algorithm, its inputs, its
   measured effect and on what code. Mark kernel-only, self-evaluated and vendor claims.
3. **Check fit:** does it need a build, LLVM, a compile database, a large corpus or a paid model?
   We have Joern, tree-sitter, one 14 GB machine and projects we can't always build.
4. **Try it cheaply.** Prototype on exported graphs and saved findings, in your run folder.
5. **Deliver a specification** someone can implement without the paper: input, steps, output, edge
   cases, tests, expected effect on precision and recall, effort, and what would prove it wrong.

Search with general technical terms only. Never name our findings or their projects in a query.
