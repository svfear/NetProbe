# LinkedIn post draft (v3, strengths angle)

Post this yourself. Numbers come from the runs in `netprobe-demo.mp4` and the benchmark table in the README.

---

I benchmarked my port scanner against nmap. It lost. That turned out to be the useful part.

NetProbe is an async Python port scanner I wrote to learn how scanning actually works: how a scanner paces itself, when a port is filtered rather than closed, how you read a banner and decide what is answering.

Same host, connect scan both sides, median of three: nmap 0.34s against NetProbe 6.73s on 32,767 ports, about 20x. Over a real network the gap narrows to 2.2x, 8.3s against 18.1s on 65,535 ports, because there the RTT sets the pace rather than the tool.

So I stopped chasing speed and built the demo around what it does that unprivileged nmap cannot:

- UDP scanning without root. nmap -sU wants CAP_NET_RAW and refuses to start.
- Four reports from one run: table, JSON, CSV and HTML.
- Signatures as data. 39 rules in one YAML file, each a regex with a confidence score. Adding a service is a text edit, not code.

Then I fixed what the benchmark and the tests exposed: phantom open ports when scanning loopback, a --timeout flag that was parsed and never used, -T2 sleeping per port instead of per host, and a SYN scan that still reported "TCP SYN" after falling back to connect.

Then I pointed the scanner at a server that lies, and it got worse before it got better. A banner of `<img src=x onerror=...>` went into the HTML report as live markup, and a banner containing a stray `[/bold]` killed the run before it wrote a single file. A scanner reads strings a stranger wrote; every report now treats them as data. 108 tests, no live traffic.

Full benchmark table with every flag, and the honest list of what it does not do (no IPv6, no OS detection, no script engine), in the README.

github.com/svfear/NetProbe

---

## Notes before you post

- **The first two lines are the hook.** "It lost" buys you the right to the rest. Do not open with the feature list.
- **Attach the MP4, not the GIF**, if LinkedIn offers the choice; the GIF degrades the small text. GIF in the first comment if you want autoplay in the feed. The package ships a 760x760 GIF only, so export or record the MP4 first.
- **The numbers are the strongest thing in the post.** If you cut anything, cut a bullet, not a number.
- **Say "I wrote" not "we built"** unless someone else actually contributed.
- **Keep the "server that lies" paragraph.** It is the only paragraph in the post that a security reviewer cannot dismiss, because it is a bug class they have all shipped themselves.
- **Keep the last paragraph.** Reviewers check whether a claim like this survives contact with the README, and that line is the proof it does.
