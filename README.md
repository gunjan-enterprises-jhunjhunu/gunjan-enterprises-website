# Gunjan Enterprises – Contractor Rewards Website

Responsive online website for admin-managed contractor purchases and reward balances.

## Included
- Mobile number + password login
- Admin and contractor roles
- Admin creates/disables contractor accounts
- Purchase entries by contractor, site, adhesive type, bags and date
- Automatic reward: ₹50 per bag for every adhesive type
- Contractor sees only their own purchase and gift history
- Gift balance additions and gift redemption deductions
- Date, site and contractor summaries
- JSON backup download
- SQLite database

## Run on your computer
1. Install Node.js 20 or newer.
2. Open this project folder in Terminal / Command Prompt.
3. Copy `.env.example` to `.env` and set:
   - `JWT_SECRET` to a long random value (32+ characters)
   - `ADMIN_MOBILE` to the admin's 10-digit mobile
   - `ADMIN_PASSWORD` to a strong password (8+ characters)
4. Install and run:

```bash
npm install
npm start
```

5. Open `http://localhost:3000`.

## Deploy online (Render)
1. Upload this project to a private GitHub repository.
2. Create a Render **Web Service** from that repository.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add environment variables:
   - `NODE_ENV=production`
   - `JWT_SECRET` (long random secret)
   - `ADMIN_MOBILE`
   - `ADMIN_PASSWORD`
   - `DATA_DIR=/var/data`
6. Attach a **Persistent Disk** to the service, mount path `/var/data`.
7. Deploy, then open the Render URL on phone or laptop.

Do not deploy without setting the environment variables. The database must be stored on the persistent disk, not the temporary application filesystem.

## Important
- Keep admin password private and change the initial password after first login by updating the deployment environment and restarting, or use a password-management feature in a later version.
- Download JSON backups regularly and keep them in a safe place.
- The project does not contain real contractor data or production credentials.
