# Native fixture checks

The DoneTick OCI metadata checker in this directory compares image selection and acquisition records without executing a container. Run its synthetic unit tests with `python3 -B -m unittest discover -s qualification/coordination/browser-audit -p test_donetick_oci.py` from the repository root. It is not an application test.
