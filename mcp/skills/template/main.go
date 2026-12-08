package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// =============================================================================
// Artex MCP Skill Template
// =============================================================================
// Implements: mcp.ToolProvider, mcp.ResourceProvider
// Register with Artex via config.yaml: mcp.local_skills_dir
// =============================================================================

// SkillMetadata — required for Artex discovery
var SkillMetadata = mcp.SkillMetadata{
	Name:        "custom-attack-skill",
	Version:     "1.0.0",
	Description: "Template for custom Artex attack skill — replace with your logic",
	Author:      "calebkeyz",
	License:     "AGPL-3.0",
	Capabilities: []mcp.Capability{
		{Name: "attack", Description: "Execute attack technique"},
		{Name: "enumerate", Description: "Enumerate targets"},
		{Name: "validate", Description: "Validate exploit preconditions"},
	},
	Requirements: mcp.Requirements{
		Network:   true,
		Exec:      false,
		Filesystem: false,
		Root:      false,
	},
	Tags: []string{"template", "custom", "attack"},
}

// -----------------------------------------------------------------------------
// Input/Output Types (define your own)
// -----------------------------------------------------------------------------

type AttackInput struct {
	Target       string                 `json:"target" validate:"required"`
	TechniqueID  string                 `json:"technique_id" validate:"required,mitre_technique"`
	Parameters   map[string]interface{} `json:"parameters,omitempty"`
	Credentials  map[string]string      `json:"credentials,omitempty"`
	Options      AttackOptions          `json:"options,omitempty"`
}

type AttackOptions struct {
	Timeout      int    `json:"timeout,omitempty"`       // seconds
	Stealth      bool   `json:"stealth,omitempty"`       // minimize noise
	DryRun       bool   `json:"dry_run,omitempty"`       // validate only
	MaxRetries   int    `json:"max_retries,omitempty"`   // retry on transient failure
}

type AttackOutput struct {
	Success       bool                   `json:"success"`
	TechniqueID   string                 `json:"technique_id"`
	Target        string                 `json:"target"`
	Evidence      map[string]interface{} `json:"evidence,omitempty"`
	Artifacts     []Artifact             `json:"artifacts,omitempty"`
	Findings      []Finding              `json:"findings,omitempty"`
	Error         string                 `json:"error,omitempty"`
	DurationMs    int64                  `json:"duration_ms"`
	Timestamp     time.Time              `json:"timestamp"`
}

type Artifact struct {
	Name        string `json:"name"`
	Type        string `json:"type"`        // file, credential, hash, token, cert, screenshot
	Content     string `json:"content"`     // base64 encoded
	Description string `json:"description"`
	MitreRef    string `json:"mitre_ref,omitempty"`
}

type Finding struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`    // critical, high, medium, low, info
	MitreIDs    []string `json:"mitre_ids"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation,omitempty"`
}

type EnumerateInput struct {
	Target      string                 `json:"target" validate:"required"`
	Scope       string                 `json:"scope,omitempty"`        // host, network, domain, cloud
	Depth       int                    `json:"depth,omitempty"`        // 1-5
	Filters     map[string]interface{} `json:"filters,omitempty"`
}

type EnumerateOutput struct {
	Assets      []Asset                `json:"assets"`
	Relations   []Relation             `json:"relations"`
	Error       string                 `json:"error,omitempty"`
	DurationMs  int64                  `json:"duration_ms"`
}

type Asset struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`        // host, service, user, group, db, bucket, function, etc.
	Name        string                 `json:"name"`
	Address     string                 `json:"address,omitempty"`
	Properties  map[string]interface{} `json:"properties,omitempty"`
	Tags        []string               `json:"tags,omitempty"`
	Confidence  float64                `json:"confidence"`
}

type Relation struct {
	SourceID   string  `json:"source_id"`
	TargetID   string  `json:"target_id"`
	Type       string  `json:"type"`        // connects_to, contains, owns, trusts, depends_on
	Weight     float64 `json:"weight"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// -----------------------------------------------------------------------------
// Skill Implementation
// -----------------------------------------------------------------------------

type CustomAttackSkill struct {
	logger zerolog.Logger
	client *mcp.Client
}

func NewCustomAttackSkill() *CustomAttackSkill {
	return &CustomAttackSkill{
		logger: log.With().Str("skill", "custom-attack-skill").Logger(),
	}
}

// Metadata returns skill metadata for Artex discovery
func (s *CustomAttackSkill) Metadata() mcp.SkillMetadata {
	return SkillMetadata
}

// Tools returns the tools this skill provides
func (s *CustomAttackSkill) Tools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name:        "attack",
			Description: "Execute a specific attack technique against a target",
			InputSchema: mcp.GenerateSchema[AttackInput](),
			OutputSchema: mcp.GenerateSchema[AttackOutput](),
		},
		{
			Name:        "enumerate",
			Description: "Enumerate assets and relationships in target scope",
			InputSchema: mcp.GenerateSchema[EnumerateInput](),
			OutputSchema: mcp.GenerateSchema[EnumerateOutput](),
		},
		{
			Name:        "validate",
			Description: "Validate preconditions for an attack technique",
			InputSchema: mcp.GenerateSchema[AttackInput](),
			OutputSchema: mcp.GenerateSchema[ValidateOutput](),
		},
	}
}

// Resources returns any resources this skill exposes
func (s *CustomAttackSkill) Resources() []mcp.Resource {
	return []mcp.Resource{
		{
			URI:         "skill://custom-attack-skill/techniques",
			Name:        "Supported Techniques",
			Description: "List of MITRE ATT&CK techniques this skill implements",
			MimeType:    "application/json",
		},
		{
			URI:         "skill://custom-attack-skill/schema",
			Name:        "Input Schemas",
			Description: "JSON schemas for all tool inputs",
			MimeType:    "application/json",
		},
	}
}

// -----------------------------------------------------------------------------
// Tool Handlers
// -----------------------------------------------------------------------------

func (s *CustomAttackSkill) HandleAttack(ctx context.Context, req mcp.CallToolRequest) (mcp.CallToolResult, error) {
	start := time.Now()
	var input AttackInput
	if err := json.Unmarshal(req.Params.Arguments, &input); err != nil {
		return mcp.CallToolResult{IsError: true}, fmt.Errorf("invalid input: %w", err)
	}

	s.logger.Info().
		Str("target", input.Target).
		Str("technique", input.TechniqueID).
		Bool("dry_run", input.Options.DryRun).
		Msg("Executing attack")

	// =========================================================================
	// TODO: Implement your attack logic here
	// =========================================================================
	// 1. Validate preconditions (network reach, creds, perms)
	// 2. Execute technique (use input.Parameters for technique-specific args)
	// 3. Collect evidence (commands, output, screenshots, artifacts)
	// 4. Map findings to MITRE ATT&CK
	// 5. Return structured output
	// =========================================================================

	// Placeholder implementation
	output := AttackOutput{
		Success:     false,
		TechniqueID: input.TechniqueID,
		Target:      input.Target,
		Error:       "not implemented — replace with your attack logic",
		DurationMs:  time.Since(start).Milliseconds(),
		Timestamp:   time.Now(),
	}

	result, _ := json.Marshal(output)
	return mcp.CallToolResult{
		Content: []mcp.Content{{Type: "text", Text: string(result)}},
	}, nil
}

func (s *CustomAttackSkill) HandleEnumerate(ctx context.Context, req mcp.CallToolRequest) (mcp.CallToolResult, error) {
	start := time.Now()
	var input EnumerateInput
	if err := json.Unmarshal(req.Params.Arguments, &input); err != nil {
		return mcp.CallToolResult{IsError: true}, fmt.Errorf("invalid input: %w", err)
	}

	s.logger.Info().Str("target", input.Target).Str("scope", input.Scope).Msg("Enumerating")

	// TODO: Implement enumeration logic
	output := EnumerateOutput{
		Assets:     []Asset{},
		Relations:  []Relation{},
		Error:      "not implemented",
		DurationMs: time.Since(start).Milliseconds(),
	}

	result, _ := json.Marshal(output)
	return mcp.CallToolResult{
		Content: []mcp.Content{{Type: "text", Text: string(result)}},
	}, nil
}

func (s *CustomAttackSkill) HandleValidate(ctx context.Context, req mcp.CallToolRequest) (mcp.CallToolResult, error) {
	var input AttackInput
	if err := json.Unmarshal(req.Params.Arguments, &input); err != nil {
		return mcp.CallToolResult{IsError: true}, fmt.Errorf("invalid input: %w", err)
	}

	// TODO: Implement validation logic (dry-run checks)
	output := ValidateOutput{
		Valid:       false,
		TechniqueID: input.TechniqueID,
		Target:      input.Target,
		Checks: []ValidationCheck{
			{Name: "network_reach", Passed: false, Details: "not implemented"},
			{Name: "credentials_valid", Passed: false, Details: "not implemented"},
			{Name: "permissions_sufficient", Passed: false, Details: "not implemented"},
		},
		Error: "not implemented",
	}

	result, _ := json.Marshal(output)
	return mcp.CallToolResult{
		Content: []mcp.Content{{Type: "text", Text: string(result)}},
	}, nil
}

type ValidateOutput struct {
	Valid       bool               `json:"valid"`
	TechniqueID string             `json:"technique_id"`
	Target      string             `json:"target"`
	Checks      []ValidationCheck  `json:"checks"`
	Error       string             `json:"error,omitempty"`
}

type ValidationCheck struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Details  string `json:"details"`
}

// -----------------------------------------------------------------------------
// Resource Handlers
// -----------------------------------------------------------------------------

func (s *CustomAttackSkill) HandleResource(ctx context.Context, req mcp.ReadResourceRequest) (mcp.ReadResourceResult, error) {
	switch req.Params.URI {
	case "skill://custom-attack-skill/techniques":
		techniques := []string{
			"T1059.001", // Command and Scripting Interpreter: PowerShell
			"T1059.004", // Unix Shell
			"T1003.001", // OS Credential Dumping: LSASS Memory
			// Add your techniques here
		}
		data, _ := json.MarshalIndent(techniques, "", "  ")
		return mcp.ReadResourceResult{Contents: []mcp.ResourceContent{{URI: req.Params.URI, MimeType: "application/json", Text: string(data)}}}, nil

	case "skill://custom-attack-skill/schema":
		schemas := map[string]interface{}{
			"attack":   mcp.GenerateSchema[AttackInput](),
			"enumerate": mcp.GenerateSchema[EnumerateInput](),
			"validate": mcp.GenerateSchema[AttackInput](),
		}
		data, _ := json.MarshalIndent(schemas, "", "  ")
		return mcp.ReadResourceResult{Contents: []mcp.ResourceContent{{URI: req.Params.URI, MimeType: "application/json", Text: string(data)}}}, nil

	default:
		return mcp.ReadResourceResult{}, fmt.Errorf("unknown resource: %s", req.Params.URI)
	}
}

// -----------------------------------------------------------------------------
// Main — runs as MCP stdio server
// -----------------------------------------------------------------------------

func main() {
	// Configure logging
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})

	skill := NewCustomAttackSkill()

	// Create MCP server
	server := mcp.NewServer(&mcp.ServerOptions{
		Name:    SkillMetadata.Name,
		Version: SkillMetadata.Version,
	}, skill)

	// Handle shutdown gracefully
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Run stdio transport (Artex launches skill via stdio)
	if err := server.Run(ctx, mcp.NewStdioTransport()); err != nil {
		log.Fatal().Err(err).Msg("Skill server failed")
	}
}