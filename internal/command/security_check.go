// Copyright IBM Corp. 2014, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/terraform/internal/security"
)

// SecurityCheckCommand scans Terraform configurations for security issues.
type SecurityCheckCommand struct {
	Meta
}

func (c *SecurityCheckCommand) Run(args []string) int {
	if len(args) > 0 {
		c.Ui.Error("The security-check command does not accept arguments.")
		return 1
	}

	root, err := os.Getwd()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Failed to get current directory: %s", err))
		return 1
	}

	scanner := security.NewScanner()
	findings, err := scanner.ScanDirectory(root)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Security scan failed: %s", err))
		return 1
	}

	c.Ui.Output("Terraform Security Checker")
	c.Ui.Output("==========================")
	c.Ui.Output(fmt.Sprintf("Scanning directory: %s", root))
	c.Ui.Output("")

	if len(findings) == 0 {
		c.Ui.Output("No security issues found.")
		c.Ui.Output("Security Score: 100/100")
		return 0
	}

	for i, finding := range findings {
		displayPath, relErr := filepath.Rel(root, finding.File)
		if relErr != nil {
			displayPath = finding.File
		}

		c.Ui.Output(fmt.Sprintf("[%d] %s - %s",
			i+1, finding.RuleID, finding.Severity))
		c.Ui.Output(fmt.Sprintf("    File: %s", displayPath))
		c.Ui.Output(fmt.Sprintf("    Line: %d", finding.Line))
		c.Ui.Output(fmt.Sprintf("    Description: %s", finding.Description))
		c.Ui.Output(fmt.Sprintf("    Recommendation: %s", finding.Recommendation))
		c.Ui.Output("")
	}

	score := calculateSecurityScore(findings)

	c.Ui.Output("--------------------------")
	c.Ui.Output(fmt.Sprintf("Total findings: %d", len(findings)))
	c.Ui.Output(fmt.Sprintf("Security Score: %d/100", score))

	return 1
}

// calculateSecurityScore calculates a score based on finding severity.
func calculateSecurityScore(findings []security.Finding) int {
	score := 100

	for _, finding := range findings {
		switch finding.Severity {
		case security.SeverityCritical:
			score -= 25
		case security.SeverityHigh:
			score -= 15
		case security.SeverityMedium:
			score -= 10
		case security.SeverityLow:
			score -= 5
		}
	}

	if score < 0 {
		return 0
	}

	return score
}

func (c *SecurityCheckCommand) Help() string {
	helpText := `
Usage: terraform [global options] security-check

  Scan Terraform configuration files for common security issues.

  This command detects hardcoded secrets, public administrative
  network access, and sensitive variables without protection.

  It reports findings and calculates a security score.
`
	return strings.TrimSpace(helpText)
}

func (c *SecurityCheckCommand) Synopsis() string {
	return "Scan Terraform configurations for security issues"
}
