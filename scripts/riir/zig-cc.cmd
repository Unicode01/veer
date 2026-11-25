@echo off
rem zig cc enables UBSan at -O0 (cc-rs passes no -O with CRATE_CC_NO_DEFAULTS);
rem its runtime is not linked on windows-gnu, so turn it off.
zig cc -target x86_64-windows-gnu -fno-sanitize=undefined %*
