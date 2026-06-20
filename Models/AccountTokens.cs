using System.Text.Json.Serialization;

namespace Auth0Example.Models;

public class AccountTokens
{
    [JsonPropertyName("id")]
    public string IdToken { get; set; } = string.Empty;

    [JsonPropertyName("at")]
    public string AccessToken { get; set; } = string.Empty;
}
