"""S-Grade SAT static validator, sandbox simulator, and STABLE diff tool for native DMN tables."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_validate_explain


class DmnValidateExplainTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        result = invoke_validate_explain(self.session.storage, tool_parameters)
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status", str(result.get("status", "FAILED")))
        yield self.create_variable_message("valid", bool(result.get("valid", False)))
        yield self.create_variable_message("result_json", json.dumps(result, ensure_ascii=False))
