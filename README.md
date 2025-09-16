# Extended Cybersecurity Tools

**Made by Beyazıt**

A comprehensive web-based cybersecurity toolkit built with Flask that provides various security-related functionalities including password generation, strength analysis, hash calculation, password management, and breach detection.

## Features

1. **Password Creator**
   - Generate secure passwords with customizable options
   - Copy passwords to clipboard
   - Save passwords with associated website/app and username

2. **Advanced Password Strength Checker**
   - Shannon entropy calculation for password complexity
   - Dynamic scoring system (0-100 points)
   - Common pattern detection (sequential numbers, keyboard patterns)
   - Visual strength bar and detailed feedback
   - Security recommendations

3. **Hash Calculator**
   - Generate cryptographic hashes using various algorithms (MD5, SHA-1, SHA-256, SHA-512)
   - Copy hash results to clipboard

4. **Password Manager**
   - View all saved passwords
   - Delete saved passwords
   - Modify existing passwords (update website/app, username, or password)
   - Generate new passwords when modifying entries
   - Organized display of website/app, username, password, and creation date

5. **Password Breach Checker**
   - Check passwords against HaveIBeenPwned database
   - K-anonymity protocol for secure checking (only first 5 SHA-1 characters sent)
   - Rate limiting and caching for optimal performance
   - Offline mode with common passwords database

6. **Email Breach Checker**
   - Check if your email has been involved in data breaches
   - Uses HaveIBeenPwned API for comprehensive breach database
   - Get detailed information about security compromises

## Requirements

- Python 3.7 or higher
- Flask 2.3.3
- Modern web browser

## Installation

1. Make sure you have Python installed on your system

2. Clone this repository:
   ```bash
   git clone <repository-url>
   cd cyber-security-checker
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. **API Key Setup (Required for Email Breach Checker):**
   - Get your free API key from [HaveIBeenPwned](https://haveibeenpwned.com/API/Key)
   - Create a `.env` file in the project directory
   - Add your API key to the `.env` file:
     ```
     HIBP_API_KEY=your_api_key_here
     ```
   - **Note:** The `.env` file is already included in `.gitignore` for security

5. Run the web application:
   ```bash
   python app.py
   ```
   
6. Open your browser and navigate to:
   ```
   http://localhost:5000
   ```

## Usage

Access the web interface at `http://localhost:5000` and use the following tools:

1. **Password Generator** - Create secure passwords with customizable options
2. **Password Strength Checker** - Analyze password security with detailed feedback
3. **Hash Calculator** - Generate cryptographic hashes (MD5, SHA-1, SHA-256, SHA-512)
4. **Password Manager** - Save, view, and manage your passwords
5. **Password Breach Checker** - Check if passwords have been compromised
6. **Email Breach Checker** - Verify if your email appears in data breaches

All tools feature a modern, responsive web interface with real-time feedback.

## File Structure

- `app.py` - Main Flask web application
- `cyber_security_checker.py` - Core security functions
- `templates/index.html` - Web interface template
- `requirements.txt` - Python dependencies
- `.env` - Environment variables (API keys) - **NOT included in repository**
- `.env.example` - Example environment file
- `.gitignore` - Git ignore file for security
- `hibp_cache.json` - Cache file for API responses (created automatically)
- `kaydedilen_sifreler.txt` - Saved passwords file (created automatically)

## Security Features

- **Environment Variables**: API keys stored securely in `.env` file
- **K-Anonymity**: Password breach checking uses only partial hashes
- **Rate Limiting**: Respects API rate limits (1.5 seconds between requests)
- **Caching**: Reduces API calls and improves performance
- **CORS Protection**: Secure cross-origin resource sharing
- **Client-side Security**: Passwords processed locally when possible
- **Modern Web Security**: HTTPS-ready with secure headers

## Security Notes

⚠️ **Important Security Information:**
- Passwords are stored locally in plain text (consider encryption for production)
- The `.env` file contains sensitive API keys - never commit to version control
- Cache files may contain hashed password data
- Always use strong, unique passwords for your accounts
- MD5 and SHA-1 hash algorithms are included for educational purposes but are not recommended for security-critical applications

## Contributing

Feel free to submit issues and enhancement requests!

## License

This project is open source and available under the MIT License.

---

**Made by Beyazıt** - A comprehensive cybersecurity tool with advanced password analysis and breach detection capabilities.
