package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSEC001HardcodedSecrets(t *testing.T) {
	tests := []struct {
		name          string
		config        string
		expectedCount int
	}{
		{
			name: "hardcoded password",
			config: `
resource "example" "test" {
  password = "MySecret123"
}`,
			expectedCount: 1,
		},
		{
			name: "hardcoded API key",
			config: `
resource "example" "test" {
  api_key = "ABC123SECRET"
}`,
			expectedCount: 1,
		},
		{
			name: "variable reference",
			config: `
resource "example" "test" {
  password = var.password
}`,
			expectedCount: 0,
		},
		{
			name: "variable interpolation",
			config: `
resource "example" "test" {
  password = "${var.password}"
}`,
			expectedCount: 0,
		},
		{
			name: "placeholder value",
			config: `
resource "example" "test" {
  password = "CHANGE_ME"
}`,
			expectedCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.tf")

			if err := os.WriteFile(file, []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}

			scanner := NewScanner()
			findings, err := scanner.ScanDirectory(dir)
			if err != nil {
				t.Fatalf("ScanDirectory returned error: %v", err)
			}

			if len(findings) != tt.expectedCount {
				t.Errorf("expected %d findings, got %d", tt.expectedCount, len(findings))
			}

			for _, finding := range findings {
				if finding.RuleID != "SEC001" {
					t.Errorf("expected SEC001, got %s", finding.RuleID)
				}

				if finding.Description == "" {
					t.Error("finding description should not be empty")
				}

				if finding.Line <= 0 {
					t.Error("finding line should be greater than zero")
				}
			}
		})
	}
}

func TestSEC001DoesNotExposeSecret(t *testing.T) {
	secret := "SuperSecretPassword123"

	dir := t.TempDir()
	file := filepath.Join(dir, "main.tf")

	config := `
resource "example" "test" {
  password = "` + secret + `"
}`

	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	scanner := NewScanner()
	findings, err := scanner.ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	result := fmt.Sprintf("%+v", findings[0])

	if strings.Contains(result, secret) {
		t.Error("security finding exposed the hardcoded secret")
	}
}

func TestSEC001JSONFiles(t *testing.T) {
	tests := []struct {
		name          string
		config        string
		expectedCount int
	}{
		{
			name: "JSON hardcoded password",
			config: `{
  "resource": {
    "example": {
      "test": {
        "password": "MyJSONSecret123"
      }
    }
  }
}`,
			expectedCount: 1,
		},
		{
			name: "JSON variable reference",
			config: `{
  "resource": {
    "example": {
      "test": {
        "password": "${var.password}"
      }
    }
  }
}`,
			expectedCount: 0,
		},
		{
			name: "JSON nested block password",
			config: `{
  "resource": {
    "example": {
      "test": {
        "connection": [
          {
            "password": "NestedJSONSecret123"
          }
        ]
      }
    }
  }
}`,
			expectedCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.tf.json")

			if err := os.WriteFile(file, []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := NewScanner().ScanDirectory(dir)
			if err != nil {
				t.Fatalf("ScanDirectory returned error: %v", err)
			}

			if len(findings) != tt.expectedCount {
				t.Errorf("expected %d findings, got %d", tt.expectedCount, len(findings))
			}
		})
	}
}

func TestSEC001NestedBlock(t *testing.T) {
	config := `
resource "example" "test" {
  connection {
    password = "NestedSecret123"
  }
}`

	dir := t.TempDir()
	file := filepath.Join(dir, "main.tf")

	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := NewScanner().ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding inside nested block, got %d", len(findings))
	}

	if findings[0].RuleID != "SEC001" {
		t.Errorf("expected SEC001, got %s", findings[0].RuleID)
	}

	if findings[0].Line != 4 {
		t.Errorf("expected finding on line 4, got %d", findings[0].Line)
	}
}

func TestSEC001NestedObject(t *testing.T) {
	config := `
resource "example" "test" {
  settings = {
    password = "NestedObjectSecret123"
  }
}`

	dir := t.TempDir()
	file := filepath.Join(dir, "main.tf")

	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := NewScanner().ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding inside nested object, got %d", len(findings))
	}

	if findings[0].RuleID != "SEC001" {
		t.Errorf("expected SEC001, got %s", findings[0].RuleID)
	}
}

func TestSEC002PublicNetworkAccess(t *testing.T) {
	tests := []struct {
		name          string
		config        string
		expectedCount int
	}{
		{
			name: "public SSH access",
			config: `
resource "aws_security_group" "test" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`,
			expectedCount: 1,
		},
		{
			name: "public RDP access",
			config: `
resource "aws_security_group" "test" {
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`,
			expectedCount: 1,
		},
		{
			name: "restricted network access",
			config: `
resource "aws_security_group" "test" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}`,
			expectedCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.tf")

			if err := os.WriteFile(file, []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := NewScanner().ScanDirectory(dir)
			if err != nil {
				t.Fatalf("ScanDirectory returned error: %v", err)
			}

			var sec002Count int
			for _, finding := range findings {
				if finding.RuleID == "SEC002" {
					sec002Count++
				}
			}

			if sec002Count != tt.expectedCount {
				t.Errorf(
					"expected %d SEC002 findings, got %d",
					tt.expectedCount,
					sec002Count,
				)
			}
		})
	}
}

func TestSEC002JSONAccurateLineNumbers(t *testing.T) {
	config := `{
  "resource": {
    "aws_security_group": {
      "first": {
        "ingress": [
          {
            "from_port": 22,
            "to_port": 22,
            "cidr_blocks": ["10.0.0.0/8"]
          }
        ]
      },
      "second": {
        "ingress": [
          {
            "from_port": 3389,
            "to_port": 3389,
            "cidr_blocks": ["0.0.0.0/0"]
          }
        ]
      }
    }
  }
}`

	dir := t.TempDir()
	file := filepath.Join(dir, "main.tf.json")

	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := NewScanner().ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	if findings[0].Line != 18 {
		t.Errorf("expected finding on line 20, got %d", findings[0].Line)
	}
}

func TestSEC002JSONRepeatedCIDRLineNumbers(t *testing.T) {
	config := `{
  "resource": {
    "aws_security_group": {
      "first": {
        "ingress": [
          {
            "from_port": 22,
            "to_port": 22,
            "cidr_blocks": ["0.0.0.0/0"]
          }
        ]
      },
      "second": {
        "ingress": [
          {
            "from_port": 3389,
            "to_port": 3389,
            "cidr_blocks": ["0.0.0.0/0"]
          }
        ]
      }
    }
  }
}`

	dir := t.TempDir()
	file := filepath.Join(dir, "main.tf.json")

	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	findings, err := NewScanner().ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	if findings[0].Line != 9 {
		t.Errorf("expected first finding on line 9, got %d", findings[0].Line)
	}

	if findings[1].Line != 18 {
		t.Errorf("expected second finding on line 18, got %d", findings[1].Line)
	}
}

func TestSEC003SensitiveVariables(t *testing.T) {
	tests := []struct {
		name          string
		config        string
		expectedCount int
	}{
		{
			name: "password variable without sensitive",
			config: `
variable "db_password" {
  type = string
}`,
			expectedCount: 1,
		},
		{
			name: "API token without sensitive",
			config: `
variable "api_token" {
  type = string
}`,
			expectedCount: 1,
		},
		{
			name: "password variable marked sensitive",
			config: `
variable "db_password" {
  type      = string
  sensitive = true
}`,
			expectedCount: 0,
		},
		{
			name: "normal variable",
			config: `
variable "region" {
  type = string
}`,
			expectedCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.tf")

			if err := os.WriteFile(file, []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := NewScanner().ScanDirectory(dir)
			if err != nil {
				t.Fatalf("ScanDirectory returned error: %v", err)
			}

			var count int
			for _, finding := range findings {
				if finding.RuleID == "SEC003" {
					count++
				}
			}

			if count != tt.expectedCount {
				t.Errorf("expected %d SEC003 findings, got %d", tt.expectedCount, count)
			}
		})
	}
}

func TestSEC001AdditionalConfigurationBlocks(t *testing.T) {
	tests := []struct {
		name   string
		config string
	}{
		{
			name: "hardcoded secret in provider",
			config: `
provider "example" {
  password = "ProviderSecret123"
}`,
		},
		{
			name: "hardcoded secret in locals",
			config: `
locals {
  db_password = "LocalSecret123"
}`,
		},
		{
			name: "hardcoded secret in output",
			config: `
output "db_password" {
  value = "OutputSecret123"
}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.tf")

			if err := os.WriteFile(file, []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := NewScanner().ScanDirectory(dir)
			if err != nil {
				t.Fatalf("ScanDirectory returned error: %v", err)
			}

			var sec001Count int
			for _, finding := range findings {
				if finding.RuleID == "SEC001" {
					sec001Count++
				}
			}

			if sec001Count != 1 {
				t.Errorf("expected 1 SEC001 finding, got %d", sec001Count)
			}
		})
	}
}
