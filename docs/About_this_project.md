# Hardware Bottleneck: When Asymmetric DDR4 Choked AVX-512 Throughput And Other Things To Say About This Project


During the mid-stages of developing DualSwitch, throughput hit an unexpected wall. The culprit wasn't the C code it was a hardware bottleneck caused by an old oversight in my test rig.

Years ago, when the machine was only used for everyday tasks, I had installed two mismatched Kingston Fury DDR4 sticks on an MSI Z490I motherboard:

- 1x 8 GB @ 2400 MHz (1.20V) (Slot #1)

- 1x 4 GB @ 3200 MHz (1.35V) (Slot #3) CPU-Z is showing for some reason slot 2 → slot 3

Because of the mismatched capacities and JEDEC profiles, the system ran in Intel Flex Mode (asymmetric dual-channel) and defaulted to the slower stick's 2400 MHz speed. Once DualSwitch started pushing high-throughput AVX-512 batch processing, the memory subsystem became the primary bottleneck.

Enabling the default XMP1 profile without manual tuning only introduced severe instability culminating in a system crash and data corruption three weeks ago, the first in the machine's four-year lifespan.

## The Manual Fix (Hardware-Level Tuning):

Instead of upgrading hardware, I tuned the existing memory subsystem manually:

- DRAM Voltage: Raised to 1.40V to stabilize the mismatched ICs.

- Memory Controller: Locked to Gear 1 (1:1 ratio between the memory controller and DRAM frequency at 1733 MHz).

- Frequency & Timings: Enabled XMP1 as a base and manually pushed the frequency to 3466 MHz with CL16-18-18-39 timings.

After hours of dedicated memory stability testing, the configuration proved 100% stable. Removing the memory bandwidth bottleneck immediately lifted DualSwitch's throughput ceiling proving once again that understanding the underlying hardware is just as critical as optimizing the software.

And yes...I know everyone is using AI in this modern "AI slop" era. As an old-school LGA 1366 overclocker, I was honestly just messing around with it at first, until I realized how powerful a workflow it becomes when you actually push it hard.

That said, AI didn't magically solve everything. Plenty of times I still had to figure out the hardest bottlenecks myself even when it felt like a slap in the face. Why? Because an LLM can't feel your hardware. It can't dial in asymmetric DDR4 Flex Mode timings, find the exact Gear 1 sweet spot for a specific CPU/IMC configuration, or tell you which architectural trade-offs actually make sense when packets hit the wire. That intuition comes from years of tuning silicon by hand.

Also, comparing AI coding productivity from 5 months ago (Round 1) to today (Round 66) feels like night and day, it's practically from another planet. Combining modern AI iteration speed with old-school hardware discipline is what made DualSwitch v6 possible.

The main lesson here is that I’m still learning and as an old-school overclocker, I found this project to be a hybrid combination that blends a bit of nostalgia with modern-day creativity.

And from the start I've learned something: As long as you know what you are doing with AI and how to test your code without your rig, you can go pretty far with it. When I started this project I didn't even use my PC to build it. I was hyped about AI, but I didn't want it to overtake the project from me, so the best thing to do was learn about my own project by myself and to be skeptical about everything AI recommended. Why? Because I wasn't sure if AI was hallucinating or not.

Even though I'm still skeptical, I can be proud of myself for how far this project has come, because I didn't want it to be "One week AI project and let’s forget". That's the reason why I decided to publish this project and keep it open source and therefore you can try it in many ways but if I could ask one thing of you, it’s to look through the code and search for the bugs or risks.

I know that with AI it’s really easy to do, but with AI there can also be false positives so be careful and do your research before you submit any fixes or comments.

---

[Hardware readings and measurement limits](hardware.md) · [Report a security issue privately](../SECURITY.md)
