# ARM Template Parameter Sanitizer

Offline scanner for ARM templates, parameter files and Bicep. It finds hardcoded secrets, unsecured password parameters, unused parameters and a short list of insecure defaults.

```
python3 scripts/sanitize_arm_params.py examples/dirty
python3 scripts/sanitize_arm_params.py examples/clean
```

Exit code 0 means no blockers. Compare the output with the `expected.txt` files under `examples/`.
