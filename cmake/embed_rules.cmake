file(READ "${INPUT_FILE}" RULES_CONTENT)
file(WRITE "${OUTPUT_FILE}"
"#pragma once\n"
"#include <string_view>\n"
"namespace warden {\n"
"inline constexpr std::string_view kEmbeddedRulesToml = R\"WARDEN_RULES(${RULES_CONTENT})WARDEN_RULES\";\n"
"} // namespace warden\n"
)
