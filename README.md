# Auth0 ASP.NET Core Sample Application

A sample ASP.NET Core MVC application demonstrating Auth0 integration using Universal Login.

## Features

- Auth0 Universal Login integration
- OpenID Connect authentication
- Display user claims after login
- Logout functionality

## Prerequisites

- [.NET 9 SDK](https://dotnet.microsoft.com/download)
- An Auth0 account (free tier available at [auth0.com](https://auth0.com))

## Auth0 Configuration

Follow these steps to configure your Auth0 tenant:

### Step 1: Create an Auth0 Account

1. Go to [auth0.com](https://auth0.com) and sign up for a free account
2. After signing up, you'll be taken to your Auth0 Dashboard

### Step 2: Create a New Application

1. In the Auth0 Dashboard, go to **Applications** > **Applications**
2. Click **+ Create Application**
3. Enter a name for your application (e.g., "ASP.NET Core Sample")
4. Select **Regular Web Applications** as the application type
5. Click **Create**

### Step 3: Configure Application Settings

After creating the application, you'll be taken to the application settings. Configure the following:

1. **Basic Information** (found in the Settings tab):
   - Note down the **Domain** (e.g., `your-tenant.auth0.com`)
   - Note down the **Client ID**
   - Note down the **Client Secret**

2. **Application URIs** (scroll down in Settings):
   - **Allowed Callback URLs**:
     ```
     https://localhost:5001/callback, http://localhost:5000/callback
     ```
   - **Allowed Logout URLs**:
     ```
     https://localhost:5001, http://localhost:5000
     ```
   - **Allowed Web Origins**:
     ```
     https://localhost:5001, http://localhost:5000
     ```

3. Click **Save Changes** at the bottom of the page

### Step 4: Configure the Application

Update `appsettings.json` with your Auth0 credentials:

```json
{
  "Auth0": {
    "Domain": "your-tenant.auth0.com",
    "ClientId": "your-client-id",
    "ClientSecret": "your-client-secret"
  }
}
```

**Important**: Never commit your `ClientSecret` to source control. For production, use environment variables or a secrets manager.

For local development, you can use User Secrets:

```bash
dotnet user-secrets init
dotnet user-secrets set "Auth0:Domain" "your-tenant.auth0.com"
dotnet user-secrets set "Auth0:ClientId" "your-client-id"
dotnet user-secrets set "Auth0:ClientSecret" "your-client-secret"
```

## Running the Application

1. Clone the repository
2. Configure Auth0 settings as described above
3. Run the application:

```bash
dotnet run
```

4. Open your browser and navigate to `https://localhost:5001`

## Usage

1. Click **Login with Auth0** on the home page
2. You'll be redirected to the Auth0 Universal Login page
3. Sign up or log in with your credentials
4. After successful authentication, you'll be redirected back to the application
5. Click **View My Claims** to see all the claims received from Auth0
6. Click **Logout** to sign out

## Project Structure

```
Auth0Example/
├── Controllers/
│   ├── AccountController.cs    # Handles login, logout, and claims display
│   └── HomeController.cs       # Home page
├── Views/
│   ├── Account/
│   │   └── Claims.cshtml       # Displays user claims
│   ├── Home/
│   │   └── Index.cshtml        # Landing page
│   └── Shared/
│       └── _Layout.cshtml      # Main layout with navigation
├── Program.cs                  # Application configuration and Auth0 setup
└── appsettings.json           # Configuration file
```

## Troubleshooting

### "Callback URL mismatch" error
Ensure the callback URL in your Auth0 application settings matches exactly with your application URL, including the protocol (http/https) and port.

### "Invalid client" error
Double-check that your `Domain`, `ClientId`, and `ClientSecret` are correctly configured in `appsettings.json`.

### Claims not showing expected values
Make sure you've requested the appropriate scopes. This application requests `openid`, `profile`, and `email` scopes.

## License

MIT
