// Copyright IBM Corp. 2014, 2026
// SPDX-License-Identifier: BUSL-1.1

package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSEC002JSONPublicAccess(t *testing.T) {
	tests := []struct {
		name string
		json string
	}{
		{
			name: "JSON public SSH IPv4",
			json: `{
				"resource": {
					"aws_security_group": {
						"example": {
							"ingress": [{
								"from_port": 22,
								"to_port": 22,
								"protocol": "tcp",
								"cidr_blocks": ["0.0.0.0/0"]
							}]
						}
					}
				}
			}`,
		},
		{
			name: "JSON public RDP IPv6",
			json: `{
				"resource": {
					"aws_security_group": {
						"example": {
							"ingress": [{
								"from_port": 3389,
								"to_port": 3389,
								"protocol": "tcp",
								"ipv6_cidr_blocks": ["::/0"]
							}]
						}
					}
				}
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "main.tf.json")

			if err := os.WriteFile(path, []byte(tt.json), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := scanJSONFile(path)
			if err != nil {
				t.Fatalf("scanJSONFile returned error: %v", err)
			}

			if len(findings) != 1 {
				t.Fatalf("expected 1 finding, got %d", len(findings))
			}

			if findings[0].RuleID != "SEC002" {
				t.Errorf("expected SEC002, got %s", findings[0].RuleID)
			}
		})
	}
}

func TestSEC003JSONSensitiveVariables(t *testing.T) {
	tests := []struct {
		name          string
		json          string
		expectedCount int
	}{
		{
			name: "password variable without sensitive",
			json: `{
				"variable": {
					"db_password": {
						"type": "string"
					}
				}
			}`,
			expectedCount: 1,
		},
		{
			name: "password variable marked sensitive",
			json: `{
				"variable": {
					"db_password": {
						"type": "string",
						"sensitive": true
					}
				}
			}`,
			expectedCount: 0,
		},
		{
			name: "normal variable",
			json: `{
				"variable": {
					"region": {
						"type": "string"
					}
				}
			}`,
			expectedCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "variables.tf.json")

			if err := os.WriteFile(path, []byte(tt.json), 0600); err != nil {
				t.Fatal(err)
			}

			findings, err := scanJSONFile(path)
			if err != nil {
				t.Fatalf("scanJSONFile returned error: %v", err)
			}

			if len(findings) != tt.expectedCount {
				t.Fatalf(
					"expected %d findings, got %d",
					tt.expectedCount,
					len(findings),
				)
			}

			if tt.expectedCount > 0 && findings[0].RuleID != "SEC003" {
				t.Errorf("expected SEC003, got %s", findings[0].RuleID)
			}
		})
	}
}
