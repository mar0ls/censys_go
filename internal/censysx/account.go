package censysx

import (
	"context"
	"errors"
	"fmt"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// ErrNoOrganization is returned by calls that act on an organization when the
// client has none configured.
var ErrNoOrganization = errors.New("this needs an organization ID: pass --org or set CENSYS_ORG")

// OrgDetails returns the organization's name, modules and member counts.
func (c *Client) OrgDetails(ctx context.Context) (*components.OrganizationDetails, error) {
	if c.orgID == "" {
		return nil, ErrNoOrganization
	}
	resp, err := c.sdk.AccountManagement.GetOrganizationDetails(ctx, operations.V3AccountmanagementOrgDetailsRequest{
		OrganizationID:      c.orgID,
		IncludeModules:      censys.Pointer(true),
		IncludeMemberCounts: censys.Pointer(true),
	})
	if err != nil {
		return nil, fmt.Errorf("organization details: %w", err)
	}
	result := resp.GetResponseEnvelopeOrganizationDetails().GetResult()
	if result == nil {
		return nil, fmt.Errorf("organization details: %w", errNoResult)
	}
	return result, nil
}

// Members walks the organization's members, calling fn for each. It stops early
// if fn returns an error, and returns how many pages it fetched.
func (c *Client) Members(ctx context.Context, fn func(components.OrganizationMember) error) (pages int, err error) {
	if c.orgID == "" {
		return 0, ErrNoOrganization
	}

	req := operations.V3AccountmanagementListOrgMembersRequest{OrganizationID: c.orgID}
	for {
		if err := ctx.Err(); err != nil {
			return pages, err
		}
		resp, err := c.sdk.AccountManagement.ListOrganizationMembers(ctx, req)
		if err != nil {
			return pages, fmt.Errorf("organization members: %w", err)
		}
		pages++

		result := resp.GetResponseEnvelopeOrganizationMembersList().GetResult()
		if result == nil {
			return pages, fmt.Errorf("organization members: %w", errNoResult)
		}
		for _, m := range result.Members {
			if err := fn(m); err != nil {
				return pages, err
			}
		}
		next := result.Pagination.NextPageToken
		if next == nil || *next == "" {
			return pages, nil
		}
		req.PageToken = next
	}
}
