package censysx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// TagFilter narrows a tag listing. Empty fields match anything.
type TagFilter struct {
	Name      string
	Privacy   string
	CreatedBy string
}

// TagParams is the editable part of a tag.
type TagParams struct {
	Name        string
	Description string
	Privacy     string
}

func need(kind, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("%s cannot be empty", kind)
	}
	return v, nil
}

// Tags lists the organization's tags.
func (c *Client) Tags(ctx context.Context, f TagFilter, fn func(components.Tag) error) (int, error) {
	req := operations.V3TagsListTagsRequest{PageSize: censys.Pointer(100)}
	if f.Name != "" {
		req.Name = censys.Pointer(f.Name)
	}
	if f.CreatedBy != "" {
		req.CreatedBy = censys.Pointer(f.CreatedBy)
	}
	if f.Privacy != "" {
		norm, err := normalizeChoice("privacy", f.Privacy, collectionPrivacy)
		if err != nil {
			return 0, err
		}
		req.Privacy = operations.Privacy(norm).ToPointer()
	}

	return walk(ctx, 0, func(token *string) ([]components.Tag, *string, error) {
		req.PageToken = token
		resp, err := c.sdk.TagsAndComments.ListTags(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("list tags: %w", err)
		}
		res := resp.GetResponseEnvelopeTagsList().GetResult()
		if res == nil {
			return nil, nil, fmt.Errorf("list tags: %w", errNoResult)
		}
		return res.Tags, res.NextPageToken, nil
	}, fn)
}

// Tag fetches one tag.
func (c *Client) Tag(ctx context.Context, id string) (*components.Tag, error) {
	id, err := need("tag ID", id)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.TagsAndComments.GetTag(ctx, operations.V3TagsGetTagRequest{TagID: id})
	if err != nil {
		return nil, fmt.Errorf("tag %s: %w", id, err)
	}
	tag := resp.GetResponseEnvelopeTag().GetResult()
	if tag == nil {
		return nil, fmt.Errorf("tag %s: %w", id, errNoResult)
	}
	return tag, nil
}

// CreateTag creates a tag. Privacy defaults to private.
func (c *Client) CreateTag(ctx context.Context, p TagParams) (*components.Tag, error) {
	name, err := need("tag name", p.Name)
	if err != nil {
		return nil, err
	}
	privacy := components.CreateTagInputBodyPrivacyPrivate
	if p.Privacy != "" {
		norm, err := normalizeChoice("privacy", p.Privacy, collectionPrivacy)
		if err != nil {
			return nil, err
		}
		privacy = components.CreateTagInputBodyPrivacy(norm)
	}
	body := components.CreateTagInputBody{Name: name, Privacy: privacy}
	if p.Description != "" {
		body.Description = censys.Pointer(p.Description)
	}

	resp, err := c.sdk.TagsAndComments.CreateTag(ctx, operations.V3TagsCreateTagRequest{CreateTagInputBody: body})
	if err != nil {
		return nil, fmt.Errorf("create tag: %w", err)
	}
	tag := resp.GetResponseEnvelopeTag().GetResult()
	if tag == nil {
		return nil, fmt.Errorf("create tag: %w", errNoResult)
	}
	return tag, nil
}

// UpdateTag changes the fields that are set in p. Unlike a collection, the tag
// API takes a partial update, so nothing is read first.
func (c *Client) UpdateTag(ctx context.Context, id string, p TagParams) (*components.Tag, error) {
	id, err := need("tag ID", id)
	if err != nil {
		return nil, err
	}
	if p == (TagParams{}) {
		return nil, errors.New("nothing to update: give a name, description or privacy")
	}

	body := components.UpdateTagInputBody{}
	if p.Name != "" {
		body.Name = censys.Pointer(p.Name)
	}
	if p.Description != "" {
		body.Description = censys.Pointer(p.Description)
	}
	if p.Privacy != "" {
		norm, err := normalizeChoice("privacy", p.Privacy, collectionPrivacy)
		if err != nil {
			return nil, err
		}
		body.Privacy = components.UpdateTagInputBodyPrivacy(norm).ToPointer()
	}

	resp, err := c.sdk.TagsAndComments.UpdateTag(ctx, operations.V3TagsUpdateTagRequest{TagID: id, UpdateTagInputBody: body})
	if err != nil {
		return nil, fmt.Errorf("update tag %s: %w", id, err)
	}
	tag := resp.GetResponseEnvelopeTag().GetResult()
	if tag == nil {
		return nil, fmt.Errorf("update tag %s: %w", id, errNoResult)
	}
	return tag, nil
}

// DeleteTag removes a tag and its assignments.
func (c *Client) DeleteTag(ctx context.Context, id string) error {
	id, err := need("tag ID", id)
	if err != nil {
		return err
	}
	if _, err := c.sdk.TagsAndComments.DeleteTag(ctx, operations.V3TagsDeleteTagRequest{TagID: id}); err != nil {
		return fmt.Errorf("delete tag %s: %w", id, err)
	}
	return nil
}

// AssignTag attaches a tag to one asset: a host IP, a certificate fingerprint
// or a hostname:port.
func (c *Client) AssignTag(ctx context.Context, tagID, assetID string) (*components.TagAssignment, error) {
	tagID, err := need("tag ID", tagID)
	if err != nil {
		return nil, err
	}
	assetID, err = need("asset ID", assetID)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.TagsAndComments.CreateTagAssignment(ctx, operations.V3TagsCreateAssignmentRequest{
		TagID:                        tagID,
		CreateTagAssignmentInputBody: components.CreateTagAssignmentInputBody{AssetID: assetID},
	})
	if err != nil {
		return nil, fmt.Errorf("assign tag %s to %s: %w", tagID, assetID, err)
	}
	a := resp.GetResponseEnvelopeTagAssignment().GetResult()
	if a == nil {
		return nil, fmt.Errorf("assign tag %s to %s: %w", tagID, assetID, errNoResult)
	}
	return a, nil
}

// UnassignTag removes one assignment from a tag.
func (c *Client) UnassignTag(ctx context.Context, tagID, assignmentID string) error {
	tagID, err := need("tag ID", tagID)
	if err != nil {
		return err
	}
	assignmentID, err = need("assignment ID", assignmentID)
	if err != nil {
		return err
	}
	if _, err := c.sdk.TagsAndComments.DeleteTagAssignment(ctx, operations.V3TagsDeleteAssignmentRequest{
		TagID: tagID, AssignmentID: assignmentID,
	}); err != nil {
		return fmt.Errorf("unassign %s from tag %s: %w", assignmentID, tagID, err)
	}
	return nil
}

// TagAssignments lists what a tag is attached to, optionally for one asset.
func (c *Client) TagAssignments(ctx context.Context, tagID, assetID string, fn func(components.TagAssignment) error) (int, error) {
	tagID, err := need("tag ID", tagID)
	if err != nil {
		return 0, err
	}
	req := operations.V3TagsListAssignmentsRequest{TagID: tagID, PageSize: censys.Pointer(100)}
	if assetID != "" {
		req.AssetID = censys.Pointer(assetID)
	}
	return walk(ctx, 0, func(token *string) ([]components.TagAssignment, *string, error) {
		req.PageToken = token
		resp, err := c.sdk.TagsAndComments.ListTagAssignments(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("assignments of tag %s: %w", tagID, err)
		}
		res := resp.GetResponseEnvelopeTagAssignmentsList().GetResult()
		if res == nil {
			return nil, nil, fmt.Errorf("assignments of tag %s: %w", tagID, errNoResult)
		}
		return res.Assignments, res.NextPageToken, nil
	}, fn)
}

// BulkAssignTag starts an operation that tags every asset matching a CenQL
// query, up to maxAssets (0 lets the API choose). It runs in the background;
// follow it with TagOperation.
func (c *Client) BulkAssignTag(ctx context.Context, tagID, query string, maxAssets int64) (*components.TagOperation, error) {
	tagID, err := need("tag ID", tagID)
	if err != nil {
		return nil, err
	}
	query, err = need("query", query)
	if err != nil {
		return nil, err
	}
	if maxAssets < 0 {
		return nil, errors.New("max assets cannot be negative")
	}
	body := components.BulkCreateTagAssignmentsInputBody{Query: query}
	if maxAssets > 0 {
		body.MaxAssets = censys.Pointer(maxAssets)
	}
	resp, err := c.sdk.TagsAndComments.BulkCreateTagAssignments(ctx, operations.V3TagsBulkCreateAssignmentsRequest{
		TagID: tagID, BulkCreateTagAssignmentsInputBody: body,
	})
	if err != nil {
		return nil, fmt.Errorf("bulk assign tag %s: %w", tagID, err)
	}
	op := resp.GetResponseEnvelopeTagOperation().GetResult()
	if op == nil {
		return nil, fmt.Errorf("bulk assign tag %s: %w", tagID, errNoResult)
	}
	return op, nil
}

// TagOperation fetches the state of a background tag operation.
func (c *Client) TagOperation(ctx context.Context, tagID, operationID string) (*components.TagOperation, error) {
	tagID, err := need("tag ID", tagID)
	if err != nil {
		return nil, err
	}
	operationID, err = need("operation ID", operationID)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.TagsAndComments.GetTagOperation(ctx, operations.V3TagsGetOperationRequest{TagID: tagID, OperationID: operationID})
	if err != nil {
		return nil, fmt.Errorf("tag operation %s: %w", operationID, err)
	}
	op := resp.GetResponseEnvelopeTagOperation().GetResult()
	if op == nil {
		return nil, fmt.Errorf("tag operation %s: %w", operationID, errNoResult)
	}
	return op, nil
}

// Comments lists comments, optionally for one asset, oldest first.
func (c *Client) Comments(ctx context.Context, assetID string, fn func(components.Comment) error) (int, error) {
	req := operations.V3CommentsListCommentsRequest{PageSize: censys.Pointer(100)}
	if assetID != "" {
		req.AssetID = censys.Pointer(assetID)
	}
	order := operations.OrderByCreateTimeAsc
	req.OrderBy = &order

	return walk(ctx, 0, func(token *string) ([]components.Comment, *string, error) {
		req.PageToken = token
		resp, err := c.sdk.TagsAndComments.ListComments(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("list comments: %w", err)
		}
		res := resp.GetResponseEnvelopeCommentsList().GetResult()
		if res == nil {
			return nil, nil, fmt.Errorf("list comments: %w", errNoResult)
		}
		return res.Comments, res.NextPageToken, nil
	}, fn)
}

// AddComment attaches a comment to an asset.
func (c *Client) AddComment(ctx context.Context, assetID, body string) (*components.Comment, error) {
	assetID, err := need("asset ID", assetID)
	if err != nil {
		return nil, err
	}
	body, err = need("comment text", body)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.TagsAndComments.CreateComment(ctx, operations.V3CommentsCreateCommentRequest{
		CreateCommentInputBody: components.CreateCommentInputBody{AssetID: assetID, Body: body},
	})
	if err != nil {
		return nil, fmt.Errorf("comment on %s: %w", assetID, err)
	}
	cm := resp.GetResponseEnvelopeComment().GetResult()
	if cm == nil {
		return nil, fmt.Errorf("comment on %s: %w", assetID, errNoResult)
	}
	return cm, nil
}

// UpdateComment replaces a comment's text.
func (c *Client) UpdateComment(ctx context.Context, id, body string) (*components.Comment, error) {
	id, err := need("comment ID", id)
	if err != nil {
		return nil, err
	}
	body, err = need("comment text", body)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.TagsAndComments.UpdateComment(ctx, operations.V3CommentsUpdateCommentRequest{
		CommentID: id, UpdateCommentInputBody: components.UpdateCommentInputBody{Body: body},
	})
	if err != nil {
		return nil, fmt.Errorf("update comment %s: %w", id, err)
	}
	cm := resp.GetResponseEnvelopeComment().GetResult()
	if cm == nil {
		return nil, fmt.Errorf("update comment %s: %w", id, errNoResult)
	}
	return cm, nil
}

// DeleteComment removes a comment.
func (c *Client) DeleteComment(ctx context.Context, id string) error {
	id, err := need("comment ID", id)
	if err != nil {
		return err
	}
	if _, err := c.sdk.TagsAndComments.DeleteComment(ctx, operations.V3CommentsDeleteCommentRequest{CommentID: id}); err != nil {
		return fmt.Errorf("delete comment %s: %w", id, err)
	}
	return nil
}
