# Reads a secret or a parameter by name. The value never reaches plan or state.
ephemeral "govault_value" "example" {
  name = "infrastructure/example"
}
