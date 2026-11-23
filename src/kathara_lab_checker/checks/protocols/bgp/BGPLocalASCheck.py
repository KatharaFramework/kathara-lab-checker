import json

from Kathara.model.Lab import Lab

from ....foundation.checks.AbstractCheck import AbstractCheck
from ....foundation.model.CheckResult import CheckResult
from ....model.FailedCheck import FailedCheck
from ....model.SuccessfulCheck import SuccessfulCheck
from ....utils import key_exists


class BGPLocalASCheck(AbstractCheck):
    """
    Checks that the BGP process of a device is configured with the expected (local) AS number,
    using the `as` field reported by `show bgp summary json`.
    """

    def __init__(self, lab: Lab, description: str = None):
        super().__init__(lab, description=description, priority=1005)

    @staticmethod
    def get_local_as(summary: dict):
        # Each address-family entry (e.g. ipv4Unicast, ipv6Unicast) reports the local AS in the `as` field.
        # As a fallback, peers also report it in the `localAs` field.
        for af_summary in summary.values():
            if not isinstance(af_summary, dict):
                continue
            if "as" in af_summary:
                return af_summary["as"]
            for peer in af_summary.get("peers", {}).values():
                if "localAs" in peer:
                    return peer["localAs"]
        return None

    def check(self, device_name: str, expected_as: int) -> CheckResult:
        self.description = f"Checking that `{device_name}` BGP process is in AS{expected_as}"

        try:
            stdout, stderr, exit_code = self.kathara_manager.exec(
                machine_name=device_name,
                command="vtysh -e 'show bgp summary json'",
                lab_hash=self.lab.hash,
                stream=False,
            )
        except Exception as e:
            return FailedCheck(self.description, str(e))

        if stderr or exit_code != 0:
            return FailedCheck(
                self.description, stderr.decode("utf-8") if stderr else f"Exit code: {exit_code}"
            )

        try:
            summary = json.loads(stdout.decode("utf-8")) if stdout else {}
        except json.JSONDecodeError as e:
            return FailedCheck(self.description, f"Cannot parse `show bgp summary json` output: {e}")

        local_as = self.get_local_as(summary)
        if local_as is None:
            return FailedCheck(
                self.description,
                f"Cannot determine the AS of `{device_name}`: BGP is not running or has no address-family configured.",
            )

        if local_as != expected_as:
            return FailedCheck(self.description, f"`{device_name}` is in AS{local_as} instead of AS{expected_as}.")

        return SuccessfulCheck(self.description)

    def run(self, device_to_as: dict[str, int]) -> list[CheckResult]:
        results = []
        for device_name, expected_as in device_to_as.items():
            self.logger.info(f"Checking {device_name} BGP local AS...")
            results.append(self.check(device_name, expected_as))
        return results

    def run_from_configuration(self, configuration: dict) -> list[CheckResult]:
        results = []
        if key_exists(["test", "protocols", "bgpd", "as"], configuration):
            self.logger.info("Checking BGP local AS numbers...")
            results.extend(self.run(configuration["test"]["protocols"]["bgpd"]["as"]))
        return results
