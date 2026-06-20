using System.Text.Json.Serialization;

namespace Auth0Example.Models;

public class AccountRegistryEntry
{
    // Short property names keep the unencrypted cookie small (one entry ≈ 200 bytes).

    [JsonPropertyName("pid")]
    public string PersonId { get; set; } = string.Empty;   // GUID N-format (no dashes)

    [JsonPropertyName("sub")]
    public string Sub { get; set; } = string.Empty;         // Auth0 sub — used internally to look up PersonId on re-login

    [JsonPropertyName("n")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("e")]
    public string Email { get; set; } = string.Empty;

    [JsonPropertyName("img")]
    public string? ImageUrl { get; set; }

    [JsonPropertyName("s")]
    public string Status { get; set; } = "active";

    [JsonPropertyName("ic")]
    public string IsCurrent { get; set; } = "no";
}
