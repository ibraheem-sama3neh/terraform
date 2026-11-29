// Copyright IBM Corp. 2014, 2026
// SPDX-License-Identifier: BUSL-1.1

package security

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/terraform/internal/configs"
	"github.com/zclconf/go-cty/cty"
)

// Scanner analyzes Terraform configuration files for security issues.
type Scanner struct {
	Parser *configs.Parser
}

// NewScanner creates a new security scanner.
func NewScanner() *Scanner {
	return &Scanner{
		Parser: configs.NewParser(nil),
	}
}

// ScanDirectory scans Terraform files in the given directory.
func (s *Scanner) ScanDirectory(root string) ([]Finding, error) {
	var findings []Finding

	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if entry.IsDir() {
			if entry.Name() == ".terraform" ||
				entry.Name() == ".git" ||
				entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".tf") &&
			!strings.HasSuffix(name, ".tf.json") {
			return nil
		}

		fileFindings, err := s.scanFile(path)
		if err != nil {
			return fmt.Errorf("failed to scan %s: %w", path, err)
		}

		findings = append(findings, fileFindings...)
		return nil
	})

	return findings, err
}

// scanFile parses one Terraform file and inspects its contents.

func (s *Scanner) scanFile(path string) ([]Finding, error) {
	if strings.HasSuffix(path, ".tf.json") {
		return scanJSONFile(path)
	}

	file, diags := s.Parser.LoadConfigFile(path)
	if file == nil {
		return nil, fmt.Errorf("failed to parse configuration: %s", diags.Error())
	}

	var findings []Finding

	// SEC001: Scan provider configurations.
	for _, provider := range file.ProviderConfigs {
		scanGenericBody(provider.Config, path, &findings)
	}

	// SEC001: Scan resource configurations.
	scanResources := func(resources []*configs.Resource) {
		for _, resource := range resources {
			scanGenericBody(resource.Config, path, &findings)
		}
	}

	scanResources(file.ManagedResources)
	scanResources(file.DataResources)
	scanResources(file.EphemeralResources)

	// SEC001: Scan local values.
	for _, local := range file.Locals {
		scanExpressionForSecrets(
			local.Expr,
			path,
			local.DeclRange.Start.Line,
			&findings,
		)

		if value, ok := staticHCLStringValue(local.Expr); ok &&
			isSensitiveVariableName(local.Name) &&
			!isPlaceholderSecret(value) {

			findings = append(findings, Finding{
				RuleID:         "SEC001",
				Severity:       SeverityHigh,
				File:           path,
				Line:           local.DeclRange.Start.Line,
				Description:    "A hardcoded secret-like value was detected. The value is hidden.",
				Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
			})
		}
	}

	// SEC001: Scan output values.
	for _, output := range file.Outputs {
		scanExpressionForSecrets(
			output.Expr,
			path,
			output.DeclRange.Start.Line,
			&findings,
		)

		if value, ok := staticHCLStringValue(output.Expr); ok &&
			isSensitiveVariableName(output.Name) &&
			!isPlaceholderSecret(value) {

			findings = append(findings, Finding{
				RuleID:         "SEC001",
				Severity:       SeverityHigh,
				File:           path,
				Line:           output.DeclRange.Start.Line,
				Description:    "A hardcoded secret-like value was detected. The value is hidden.",
				Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
			})
		}
	}

	// SEC003: Check variables that may contain sensitive information.
	for _, variable := range file.Variables {
		if isSensitiveVariableName(variable.Name) && !variable.Sensitive {
			findings = append(findings, Finding{
				RuleID:         "SEC003",
				Severity:       SeverityMedium,
				File:           path,
				Line:           variable.DeclRange.Start.Line,
				Description:    "A variable that appears to contain sensitive information is not marked as sensitive.",
				Recommendation: "Set sensitive = true for variables containing passwords, tokens, or other secrets.",
			})
		}
	}

	return findings, nil
}

var secretAttributeNames = map[string]bool{
	"password":      true,
	"passwd":        true,
	"client_secret": true,
	"api_key":       true,
	"access_key":    true,
	"secret_key":    true,
	"private_key":   true,
	"token":         true,
	"auth_token":    true,
	"access_token":  true,
	"refresh_token": true,
}

// scanBodyForSecrets checks attributes and nested blocks recursively.
func scanBodyForSecrets(body *hclsyntax.Body, path string, findings *[]Finding) {

	for name, attr := range body.Attributes {
		// Check direct secret attributes.
		if secretAttributeNames[strings.ToLower(name)] {
			value, ok := staticStringValue(attr.Expr)
			if ok && !isPlaceholderSecret(value) {
				*findings = append(*findings, Finding{
					RuleID:         "SEC001",
					Severity:       SeverityHigh,
					File:           path,
					Line:           attr.Expr.Range().Start.Line,
					Description:    "A hardcoded secret-like value was detected. The value is hidden.",
					Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
				})
			}
		}

		// Also inspect nested objects and tuples inside attributes.
		scanExpressionForSecrets(
			attr.Expr,
			path,
			attr.Expr.Range().Start.Line,
			findings,
		)
	}

	for _, block := range body.Blocks {
		if block.Type == "ingress" {
			scanIngressBlock(block.Body, path, findings)
		}

		scanBodyForSecrets(block.Body, path, findings)
	}
}

// scanIngressBlock checks for publicly exposed administrative ports.
func scanIngressBlock(body *hclsyntax.Body, path string, findings *[]Finding) {
	fromAttr, hasFrom := body.Attributes["from_port"]
	toAttr, hasTo := body.Attributes["to_port"]

	if !hasFrom || !hasTo {
		return
	}

	from, ok1 := staticNumberValue(fromAttr.Expr)
	to, ok2 := staticNumberValue(toAttr.Expr)

	if !ok1 || !ok2 {
		return
	}

	adminPortOpen := (from <= 22 && to >= 22) ||
		(from <= 3389 && to >= 3389)

	if !adminPortOpen {
		return
	}

	for _, name := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		attr, exists := body.Attributes[name]
		if !exists {
			continue
		}

		value, diags := attr.Expr.Value(nil)
		if diags.HasErrors() || !value.IsKnown() || value.IsNull() {
			continue
		}

		if value.Type().IsTupleType() ||
			value.Type().IsListType() ||
			value.Type().IsSetType() {
			iter := value.ElementIterator()

			for iter.Next() {
				_, element := iter.Element()
				if element.IsKnown() && !element.IsNull() &&
					element.Type().Equals(cty.String) {
					checkPublicCIDR(
						element.AsString(),
						attr.Range().Start.Line,
						path,
						findings,
					)
				}
			}
		} else if value.Type().Equals(cty.String) {
			checkPublicCIDR(
				value.AsString(),
				attr.Range().Start.Line,
				path,
				findings,
			)
		}
	}
}

// staticNumberValue returns a static numeric expression as an integer.
func staticNumberValue(expr hclsyntax.Expression) (int64, bool) {
	value, diags := expr.Value(nil)
	if diags.HasErrors() || !value.IsKnown() || value.IsNull() ||
		!value.Type().Equals(cty.Number) {
		return 0, false
	}

	number, _ := value.AsBigFloat().Int64()
	return number, true
}

// checkPublicCIDR reports publicly accessible administrative ports.
func checkPublicCIDR(cidr string, line int, path string, findings *[]Finding) {
	if cidr != "0.0.0.0/0" && cidr != "::/0" {
		return
	}

	*findings = append(*findings, Finding{
		RuleID:         "SEC002",
		Severity:       SeverityHigh,
		File:           path,
		Line:           line,
		Description:    "An administrative port (SSH or RDP) is exposed to the public internet.",
		Recommendation: "Restrict administrative access to trusted IP addresses instead of allowing public access.",
	})
}

func scanExpressionForSecrets(
	expr hcl.Expression,
	path string,
	line int,
	findings *[]Finding,
) {
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			if key, ok := staticStringValue(item.KeyExpr); ok &&
				secretAttributeNames[strings.ToLower(key)] {

				if value, ok := staticStringValue(item.ValueExpr); ok &&
					!isPlaceholderSecret(value) {

					*findings = append(*findings, Finding{
						RuleID:         "SEC001",
						Severity:       SeverityHigh,
						File:           path,
						Line:           item.ValueExpr.Range().Start.Line,
						Description:    "A hardcoded secret-like value was detected. The value is hidden.",
						Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
					})
				}
			}

			scanExpressionForSecrets(
				item.ValueExpr,
				path,
				line,
				findings,
			)
		}

	case *hclsyntax.TupleConsExpr:
		for _, item := range e.Exprs {
			scanExpressionForSecrets(item, path, line, findings)
		}
	}
}

// staticStringValue returns a string only when the expression is fully static.

func staticStringValue(expr hclsyntax.Expression) (string, bool) {
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		if e.Val.IsKnown() && !e.Val.IsNull() && e.Val.Type().Equals(cty.String) {
			return e.Val.AsString(), true
		}

	case *hclsyntax.TemplateExpr:
		if !e.IsStringLiteral() {
			return "", false
		}

		value, diags := e.Value(nil)
		if diags.HasErrors() || !value.IsKnown() ||
			value.IsNull() || !value.Type().Equals(cty.String) {
			return "", false
		}

		return value.AsString(), true

	case *hclsyntax.ObjectConsKeyExpr:
		// Unwrap object keys such as password = "secret".
		if value, ok := staticStringValue(e.Wrapped); ok {
			return value, true
		}

		// Unquoted object keys may be represented as simple traversals.
		if !e.ForceNonLiteral {
			traversal, diags := hcl.AbsTraversalForExpr(e.Wrapped)
			if !diags.HasErrors() && len(traversal) == 1 {
				if root, ok := traversal[0].(hcl.TraverseRoot); ok {
					return root.Name, true
				}
			}
		}
	}

	return "", false
}

// isPlaceholderSecret ignores common example and placeholder values.
func isPlaceholderSecret(value string) bool {
	value = strings.TrimSpace(strings.ToLower(value))

	if value == "" {
		return true
	}

	placeholders := []string{
		"change_me",
		"changeme",
		"replace_me",
		"your_password",
		"your_api_key",
		"example",
		"dummy",
		"placeholder",
		"test",
	}

	for _, placeholder := range placeholders {
		if value == placeholder {
			return true
		}
	}

	return false
}

// scanGenericBody scans a generic HCL body.
func scanGenericBody(body hcl.Body, path string, findings *[]Finding) {
	// Native HCL files provide a syntax tree that supports
	// recursive inspection of attributes and nested blocks.
	if syntaxBody, ok := body.(*hclsyntax.Body); ok {
		scanBodyForSecrets(syntaxBody, path, findings)
		return
	}

	// JSON configuration bodies use the generic HCL interface.
	attrs, diags := body.JustAttributes()
	if diags.HasErrors() {
		return
	}

	for name, attr := range attrs {
		if !secretAttributeNames[strings.ToLower(name)] {
			continue
		}

		value, ok := staticHCLStringValue(attr.Expr)
		if !ok || isPlaceholderSecret(value) {
			continue
		}

		*findings = append(*findings, Finding{
			RuleID:         "SEC001",
			Severity:       SeverityHigh,
			File:           path,
			Line:           attr.Range.Start.Line,
			Description:    "A hardcoded secret-like value was detected. The value is hidden.",
			Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
		})
	}
}

// staticHCLStringValue returns a static string from a generic HCL expression.
func staticHCLStringValue(expr hcl.Expression) (string, bool) {
	if len(expr.Variables()) != 0 {
		return "", false
	}

	value, diags := expr.Value(nil)
	if diags.HasErrors() || !value.IsKnown() || value.IsNull() {
		return "", false
	}

	if value.Type() != cty.String {
		return "", false
	}

	return value.AsString(), true
}

// jsonNode stores a JSON value together with its source location.
type jsonNode struct {
	Value      interface{}
	Line       int
	Children   map[string]*jsonNode
	ChildKeys  []string
	ChildNodes []*jsonNode
	Elements   []*jsonNode
}

// scanJSONFile scans a Terraform JSON configuration recursively.
func scanJSONFile(path string) ([]Finding, error) {
	source, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// SEC001: Scan for hardcoded secrets.
	decoder := json.NewDecoder(bytes.NewReader(source))
	var findings []Finding

	if err := scanJSONValue(decoder, source, "", 0, path, &findings); err != nil {
		return nil, fmt.Errorf("failed to scan JSON: %w", err)
	}

	// Decode JSON numbers without converting them to floating-point values.
	structureDecoder := json.NewDecoder(bytes.NewReader(source))
	structureDecoder.UseNumber()

	var root map[string]interface{}
	if err := structureDecoder.Decode(&root); err != nil {
		return nil, fmt.Errorf("failed to decode JSON structure: %w", err)
	}

	// SEC003: Scan sensitive variable declarations.
	scanJSONVariables(root, source, path, &findings)

	// SEC002: Scan public administrative ingress rules
	// while preserving the original JSON source locations.
	nodeDecoder := json.NewDecoder(bytes.NewReader(source))
	nodeDecoder.UseNumber()

	rootNode, err := decodeJSONNode(nodeDecoder, source)
	if err != nil {
		return nil, fmt.Errorf("failed to decode JSON locations: %w", err)
	}

	scanJSONIngressNode(rootNode, path, &findings)

	return findings, nil
}

func decodeJSONNode(decoder *json.Decoder, source []byte) (*jsonNode, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}

	offset := decoder.InputOffset()
	line := 1 + bytes.Count(source[:offset], []byte{'\n'})

	node := &jsonNode{
		Line:     line,
		Children: make(map[string]*jsonNode),
	}

	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}

				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("invalid JSON object key")
				}

				child, err := decodeJSONNode(decoder, source)
				if err != nil {
					return nil, err
				}

				node.Children[key] = child
				node.ChildKeys = append(node.ChildKeys, key)
				node.ChildNodes = append(node.ChildNodes, child)
			}

			_, err := decoder.Token()
			return node, err

		case '[':
			for decoder.More() {
				child, err := decodeJSONNode(decoder, source)
				if err != nil {
					return nil, err
				}

				node.Elements = append(node.Elements, child)
			}

			_, err := decoder.Token()
			return node, err
		}

	case json.Number:
		node.Value = value

	default:
		node.Value = value
	}

	return node, nil
}
func scanJSONIngressNode(node *jsonNode, path string, findings *[]Finding) {
	if node == nil {
		return
	}

	for i, child := range node.ChildNodes {
		key := node.ChildKeys[i]

		if key == "ingress" {
			scanJSONIngressNodeBlocks(child, path, findings)
		}

		scanJSONIngressNode(child, path, findings)
	}

	for _, child := range node.Elements {
		scanJSONIngressNode(child, path, findings)
	}
}

func jsonNumberValue(value interface{}) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}

	result, err := number.Int64()
	if err != nil {
		return 0, false
	}

	return result, true
}

func scanJSONIngressNodeBlocks(node *jsonNode, path string, findings *[]Finding) {
	if node == nil {
		return
	}

	var blocks []*jsonNode

	if len(node.Elements) > 0 {
		blocks = node.Elements
	} else if len(node.Children) > 0 {
		blocks = []*jsonNode{node}
	} else {
		return
	}

	for _, block := range blocks {
		if block == nil {
			continue
		}

		fromNode := block.Children["from_port"]
		toNode := block.Children["to_port"]

		if fromNode == nil || toNode == nil {
			continue
		}

		from, ok1 := jsonNumberValue(fromNode.Value)
		to, ok2 := jsonNumberValue(toNode.Value)

		if !ok1 || !ok2 {
			continue
		}

		adminPortOpen := (from <= 22 && to >= 22) ||
			(from <= 3389 && to >= 3389)

		if !adminPortOpen {
			continue
		}

		for _, key := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
			cidrNode := block.Children[key]
			if cidrNode == nil {
				continue
			}

			var cidrNodes []*jsonNode

			if len(cidrNode.Elements) > 0 {
				cidrNodes = cidrNode.Elements
			} else {
				cidrNodes = []*jsonNode{cidrNode}
			}

			for _, item := range cidrNodes {
				if item == nil {
					continue
				}

				cidr, ok := item.Value.(string)
				if !ok {
					continue
				}

				checkPublicCIDR(
					cidr,
					item.Line,
					path,
					findings,
				)
			}
		}
	}
}

// scanJSONValue recursively scans JSON objects and arrays for SEC001.
func scanJSONValue(
	decoder *json.Decoder,
	source []byte,
	currentKey string,
	keyLine int,
	path string,
	findings *[]Finding,
) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}

	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}

				key, ok := keyToken.(string)
				if !ok {
					continue
				}

				offset := decoder.InputOffset()
				line := 1 + bytes.Count(source[:offset], []byte{'\n'})

				if err := scanJSONValue(
					decoder,
					source,
					key,
					line,
					path,
					findings,
				); err != nil {
					return err
				}
			}

			_, err = decoder.Token()
			return err

		case '[':
			for decoder.More() {
				if err := scanJSONValue(
					decoder,
					source,
					currentKey,
					keyLine,
					path,
					findings,
				); err != nil {
					return err
				}
			}

			_, err := decoder.Token()
			return err
		}

	case string:
		if secretAttributeNames[strings.ToLower(currentKey)] &&
			!isPlaceholderSecret(value) &&
			!strings.Contains(value, "${") &&
			!strings.Contains(value, "%{") {

			*findings = append(*findings, Finding{
				RuleID:         "SEC001",
				Severity:       SeverityHigh,
				File:           path,
				Line:           keyLine,
				Description:    "A hardcoded secret-like value was detected. The value is hidden.",
				Recommendation: "Avoid hardcoding secrets. Use a secure secret manager or protected input mechanism.",
			})
		}
	}

	return nil
}

// scanJSONVariables checks sensitive variables in Terraform JSON files.
func scanJSONVariables(
	root map[string]interface{},
	source []byte,
	path string,
	findings *[]Finding,
) {
	variables, ok := root["variable"].(map[string]interface{})
	if !ok {
		return
	}

	for name, rawConfig := range variables {
		if !isSensitiveVariableName(name) {
			continue
		}

		config, ok := rawConfig.(map[string]interface{})
		if !ok {
			continue
		}

		sensitive, _ := config["sensitive"].(bool)
		if sensitive {
			continue
		}

		*findings = append(*findings, Finding{
			RuleID:         "SEC003",
			Severity:       SeverityMedium,
			File:           path,
			Line:           jsonLineForText(source, fmt.Sprintf("%q", name)),
			Description:    "A variable that appears to contain sensitive information is not marked as sensitive.",
			Recommendation: "Set sensitive = true for variables containing passwords, tokens, or other secrets.",
		})
	}
}

// scanJSONIngress recursively checks JSON ingress blocks for public access.
// jsonLineForText returns the line containing a JSON text fragment.
func jsonLineForText(source []byte, target string) int {
	offset := bytes.Index(source, []byte(target))
	if offset < 0 {
		return 1
	}

	return 1 + bytes.Count(source[:offset], []byte{'\n'})
}

// isSensitiveVariableName checks whether a variable name suggests sensitive data.
func isSensitiveVariableName(name string) bool {
	name = strings.ToLower(name)

	sensitiveTerms := []string{
		"password",
		"passwd",
		"secret",
		"token",
		"api_key",
		"access_key",
		"private_key",
		"client_secret",
		"auth_token",
	}

	for _, term := range sensitiveTerms {
		if strings.Contains(name, term) {
			return true
		}
	}

	return false
}
