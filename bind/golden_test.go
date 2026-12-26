package bind_test

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// target hides the type parameter of a plan.
type target struct {
	decode     func(bind.Source) (any, error)
	encode     func(any) (bind.Source, error)
	single     bool // a bare element of "v" becomes a list
	schema     func() *bind.Schema
	parameters func() []bind.Parameter
	required   func() bool
}

func plan[T any](t testing.TB) target {
	t.Helper()
	p, err := bind.For[T]()
	if err != nil {
		t.Fatal(err)
	}
	return target{
		decode: func(s bind.Source) (any, error) {
			v, err := p.Decode(s)
			if err != nil {
				return nil, err
			}
			return v, nil
		},
		encode:     func(v any) (bind.Source, error) { return p.Encode(v.(*T)) },
		schema:     p.JSONSchema,
		parameters: p.Parameters,
		required:   p.BodyRequired,
	}
}

func single(t target) target {
	t.single = true
	return t
}

type (
	object[T any] struct {
		V T `json:"v"`
	}

	scim struct {
		C string `json:"c" check:"trim,min=1,max=5"`
	}
	nestedInput struct {
		V struct {
			B *[]scim `json:"b"`
			D string  `json:"d" check:"email"`
		} `json:"v"`
	}

	embeddedBase struct {
		A string  `json:"a"`
		B *string `json:"b"`
	}
	embeddedInput struct {
		embeddedBase
		A float64 `json:"a"`
	}

	permissionChoice struct {
		_          struct{} `check:"xor"`
		Permission *struct {
			Permission map[string][]string `json:"permission"`
		}
		Permissions *struct {
			Permissions map[string][]string `json:"permissions"`
		}
	}
	xorInput struct {
		Role *string `json:"role"`
		permissionChoice
	}

	roleRef struct {
		_    struct{} `check:"union"`
		Name *struct {
			RoleName string `json:"roleName" check:"nonempty"`
		}
		ID *struct {
			RoleID string `json:"roleId" check:"nonempty"`
		}
	}
	unionInput struct {
		OrganizationID *string `json:"organizationId"`
		roleRef
	}

	selectionInput struct {
		_         struct{} `check:"union"`
		AccountID *struct {
			_         struct{} `check:"strict"`
			AccountID string   `json:"accountId"`
			UserID    *string  `json:"userId"`
		}
		Cookie *struct {
			_                struct{} `check:"strict"`
			UseAccountCookie bool     `json:"useAccountCookie" check:"oneof=true"`
			UserID           *string  `json:"userId"`
		}
	}

	idpMetadata struct {
		_        struct{} `check:"union" msg:"entityID is required"`
		Metadata *struct {
			Metadata string `json:"metadata" check:"min=1"`
		}
		EntityID *struct {
			EntityID string `json:"entityID" check:"min=1"`
		}
	}

	notBlank    string
	refineInput struct {
		V     notBlank `json:"v" check:"min=2"`
		Email *string  `json:"email" check:"email"`
	}
	distinct []string

	signUpInput struct {
		Name        string         `json:"name"`
		Email       string         `json:"email" check:"email"`
		Password    string         `json:"password" check:"nonempty"`
		Image       *string        `json:"image"`
		CallbackURL *string        `json:"callbackURL"`
		RememberMe  *bool          `json:"rememberMe"`
		Extra       map[string]any `json:",embed" check:"record"`
	}
)

func (s notBlank) Validate() error {
	if strings.TrimSpace(string(s)) == "" {
		return errors.New("v cannot be blank")
	}
	return nil
}

func (in *refineInput) Validate() error {
	if in.Email == nil || *in.Email == "" {
		return bind.Invalid("Email is required", "email")
	}
	return nil
}

func (l distinct) Validate() error {
	var errs []error
	seen := map[string]bool{}
	for _, s := range l {
		if seen[s] && len(errs) == 0 {
			errs = append(errs, errors.New("duplicates"))
		}
		seen[s] = true
	}
	if seen["b"] {
		errs = append(errs, bind.Invalid("no b"))
	}
	return errors.Join(errs...)
}

func goldenTargets(t testing.TB) map[string]target {
	return map[string]target{
		"string":         plan[object[string]](t),
		"stringOptional": plan[object[*string]](t),
		"stringNullish":  plan[object[opt.Value[string]]](t),
		"stringNullable": plan[struct {
			V *string `json:"v" check:"required,nullable"`
		}](t),
		"stringDefault": plan[struct {
			V *string `json:"v" default:"/"`
		}](t),
		"stringLimits": plan[struct {
			V string `json:"v" check:"min=2,max=3"`
		}](t),
		"stringLength": plan[struct {
			V string `json:"v" check:"length=2"`
		}](t),
		"stringNonempty": plan[struct {
			V string `json:"v" check:"nonempty" msg:"v cannot be empty"`
		}](t),
		"stringMinMessage": plan[struct {
			V string `json:"v" check:"min=2,max=3" msg.min:"too short"`
		}](t),
		"stringTrim": plan[struct {
			V string `json:"v" check:"trim,min=1,max=3"`
		}](t),
		"stringTrimLast": plan[struct {
			V string `json:"v" check:"min=1,max=3,trim"`
		}](t),
		"stringCase": plan[struct {
			V string  `json:"v" check:"lower"`
			W *string `json:"w" check:"upper"`
		}](t),
		"stringCoerce": plan[struct {
			V string `json:"v" check:"coerce"`
		}](t),
		"stringCoerceOptional": plan[struct {
			V *string `json:"v" check:"coerce,nonempty" msg:"no"`
		}](t),
		"stringParts": plan[struct {
			V string `json:"v" check:"startswith=a,endswith=b,includes=bc"`
		}](t),
		"email": plan[struct {
			V string `json:"v" check:"email"`
		}](t),
		"emailMax": plan[struct {
			V string `json:"v" check:"email,max=16"`
		}](t),
		"url": plan[struct {
			V string `json:"v" check:"url"`
		}](t),
		"urlMin": plan[struct {
			V *string `json:"v" check:"url,min=30"`
		}](t),
		"redirectURI": plan[struct {
			V string `json:"v" check:"redirecturi"`
		}](t),
		"safeURL": plan[struct {
			V string `json:"v" check:"safeurl"`
		}](t),
		"ip": plan[struct {
			V *string `json:"v" check:"ipv4"`
			W *string `json:"w" check:"ipv6"`
		}](t),
		"regex": plan[struct {
			V string `json:"v" check:"regex='^0x[a-fA-F0-9]{1,3}$',length=4"`
		}](t),
		"regexFlags": plan[struct {
			V string  `json:"v" check:"regex=(?i)^a/[/b]$" msg:"bad v"`
			W *string `json:"w" check:"regex=(?i)^a/[/b]$"`
		}](t),
		"enum": plan[struct {
			V string `json:"v" check:"oneof=code add remove"`
		}](t),
		"enumOptional": plan[struct {
			V *string `json:"v" check:"oneof=code add"`
		}](t),
		"enumPipe": plan[struct {
			V *string `json:"v" check:"string,oneof=code"`
		}](t),
		"enumPipeDefault": plan[struct {
			V string `json:"v" check:"lower,oneof=replace add remove" default:"replace"`
		}](t),
		"literal": plan[struct {
			V string `json:"v" check:"oneof=code"`
		}](t),
		"literalTrue": plan[struct {
			V bool `json:"v" check:"oneof=true"`
		}](t),
		"literalNumber": plan[struct {
			V int `json:"v" check:"oneof=1 5"`
		}](t),
		"bool": plan[object[bool]](t),
		"boolDefault": plan[struct {
			V *bool `json:"v" default:"true"`
		}](t),
		"boolCoerce": plan[struct {
			V *bool `json:"v" check:"coerce"`
		}](t),
		"number": plan[object[float64]](t),
		"numberLimits": plan[struct {
			V float64 `json:"v" check:"min=1,max=5"`
		}](t),
		"numberInt": plan[struct {
			V int64 `json:"v" check:"positive"`
		}](t),
		"numberIntNullable": plan[struct {
			V opt.Value[int] `json:"v" check:"int,positive"`
		}](t),
		"numberNonnegative": plan[struct {
			V *int `json:"v" check:"nonnegative,max=5" default:"3"`
		}](t),
		"numberExclusive": plan[struct {
			V float64 `json:"v" check:"gt=1,lt=5"`
		}](t),
		"numberCoerce": plan[struct {
			V *int `json:"v" check:"coerce,int,nonnegative"`
		}](t),
		"numberCoerceRequired": plan[struct {
			V float64 `json:"v" check:"coerce"`
		}](t),
		"int32":       plan[object[int32]](t),
		"any":         plan[object[any]](t),
		"anyOptional": plan[object[opt.Value[any]]](t),
		"stringOrNumber": plan[struct {
			V any `json:"v" check:"type=string|number"`
		}](t),
		"filterValue": plan[struct {
			V any `json:"v" check:"optional,type=string|number|boolean|string[]|number[]"`
		}](t),
		"never": plan[struct {
			V any `json:"v" check:"never" msg:"v cannot be set"`
		}](t),
		"date": plan[object[time.Time]](t),
		"list": plan[object[[]string]](t),
		"listLimits": plan[struct {
			V []string `json:"v" check:"min=1,max=1" each:"trim,min=1"`
		}](t),
		"listLiteral": plan[struct {
			V []string `json:"v" check:"length=1" msg:"v must contain only a" each:"oneof=a"`
		}](t),
		"listOptional": plan[struct {
			V *[]string `json:"v" each:"email"`
		}](t),
		"oneOrMany": single(plan[struct {
			V []string `json:"v" check:"single"`
		}](t)),
		"oneOrManyNonempty": single(plan[struct {
			V []string `json:"v" check:"optional,single,nonempty"`
		}](t)),
		"oneOrManyURL": single(plan[struct {
			V []string `json:"v" check:"optional,single,min=1" each:"redirecturi"`
		}](t)),
		"record":      plan[object[map[string]any]](t),
		"permissions": plan[object[*map[string][]string]](t),
		"recordNullable": plan[struct {
			V *map[string]map[string]any `json:"v" each:"nullable"`
		}](t),
		"strict": plan[struct {
			_ struct{} `check:"strict,optional"`
			A *float64 `json:"a"`
		}](t),
		"strictNested": plan[object[struct {
			_ struct{} `check:"strict"`
			B *string  `json:"b"`
		}]](t),
		"loose": plan[struct {
			A     *float64       `json:"a"`
			Extra map[string]any `json:",embed"`
		}](t),
		"catchall": plan[struct {
			A     *float64            `json:"a"`
			Extra map[string][]string `json:",embed"`
		}](t),
		"record_intersection": plan[struct {
			A     float64        `json:"a"`
			B     string         `json:"b" check:"nonempty"`
			Extra map[string]any `json:",embed" check:"record"`
		}](t),
		"optionalBody": plan[struct {
			_ struct{} `check:"optional"`
			A *float64 `json:"a"`
		}](t),
		"nested":       plan[nestedInput](t),
		"embedded":     plan[embeddedInput](t),
		"xor":          plan[xorInput](t),
		"union":        plan[unionInput](t),
		"selection":    plan[selectionInput](t),
		"unionMessage": plan[object[idpMetadata]](t),
		"refine":       plan[refineInput](t),
		"refineList": plan[struct {
			V distinct `json:"v" check:"max=2"`
		}](t),
		"signUp": plan[signUpInput](t),
		"order": plan[struct {
			Z string    `json:"z"`
			A string    `json:"a"`
			M []float64 `json:"m"`
			K struct {
				Z float64 `json:"z"`
				A float64 `json:"a"`
			} `json:"k"`
		}](t),
	}
}

type golden struct {
	Schemas map[string]struct {
		Required bool     `json:"required"`
		Schema   any      `json:"schema"`
		Cases    [][3]any `json:"cases"`
	} `json:"schemas"`
	Parameters any `json:"parameters"`
}

func loadGolden(t testing.TB) golden {
	t.Helper()
	data, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := jsonx.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// source builds the input of a golden case.
func source(input any) bind.Source {
	if input == "$undefined" {
		return bind.Source{}
	}
	return bind.Source{Body: input, HasBody: true}
}

// TestGolden compares messages and decoded values with testdata/golden.json,
// which testdata/gen.mjs made with the original validator.
func TestGolden(t *testing.T) {
	t.Parallel()
	targets, g := goldenTargets(t), loadGolden(t)
	for name := range targets {
		if _, ok := g.Schemas[name]; !ok {
			t.Errorf("no golden cases for %q", name)
		}
	}
	for name, want := range g.Schemas {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target, ok := targets[name]
			if !ok {
				t.Fatal("no Go type for this schema")
			}
			if len(want.Cases) < 5 {
				t.Fatalf("only %d cases", len(want.Cases))
			}
			for _, c := range want.Cases {
				input, message, output := c[0], c[1], c[2]
				text, _ := jsonx.Marshal(input)
				v, err := target.decode(source(input))
				if message != nil {
					if err == nil || err.Error() != message {
						t.Errorf("%s\n got %v\nwant %v", text, err, message)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s\n got %v\nwant no error", text, err)
					continue
				}
				encoded, err := target.encode(v)
				if m, ok := output.(map[string]any); ok && target.single && m["v"] != nil {
					if _, ok := m["v"].([]any); !ok {
						m["v"] = []any{m["v"]}
					}
				}
				if output == nil {
					output = map[string]any{} // no body at all
				}
				if err != nil {
					t.Errorf("%s: Encode: %v", text, err)
				} else if !reflect.DeepEqual(encoded.Body, output) {
					t.Errorf("%s decodes to %#v, want %#v", text, encoded.Body, output)
				}
			}
		})
	}
}

// TestGoldenSchema compares API schemas with those of the open-api plugin.
func TestGoldenSchema(t *testing.T) {
	t.Parallel()
	targets, g := goldenTargets(t), loadGolden(t)
	for name, want := range g.Schemas {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := targets[name]
			if got := asTree(t, target.schema()); !reflect.DeepEqual(got, want.Schema) {
				a, _ := jsonx.Marshal(got)
				b, _ := jsonx.Marshal(want.Schema)
				t.Errorf("\n got %s\nwant %s", a, b)
			}
			if got := target.required(); got != want.Required {
				t.Errorf("BodyRequired = %v", got)
			}
		})
	}
	query := plan[struct {
		ID    string   `path:"id"`
		Limit *int     `query:"limit" check:"coerce,int" doc:"How many"`
		Role  []string `query:"role" check:"optional,single"`
	}](t)
	got := asTree(t, query.parameters()).([]any)
	want := g.Parameters.([]any)
	if len(got) != len(want) {
		t.Fatalf("parameters = %v, want %v", got, want)
	}
	for _, w := range want {
		found := false
		for _, p := range got {
			found = found || reflect.DeepEqual(p, w)
		}
		if !found {
			t.Errorf("parameters %v lack %v", got, w)
		}
	}
}

func asTree(t *testing.T, v any) any {
	t.Helper()
	text, err := jsonx.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := jsonx.Decode(text)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}
