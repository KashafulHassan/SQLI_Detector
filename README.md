# React + Vite

This template provides a minimal setup to get React working in Vite with HMR and some Oxlint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the Oxlint configuration

If you are developing a production application, we recommend using TypeScript with type-aware lint rules enabled. Check out the [TS template](https://github.com/vitejs/vite/tree/main/packages/create-vite/template-react-ts) for information on how to integrate TypeScript and Oxlint's TypeScript related rules in your project.

## Technologies Used
- React.js
- Vite
- Python
- FastAPI
- SQLite/PostgreSQL (as configured)

## Python Libraries Installation

Run this command inside the backend folder:

```bash
py -m pip install fastapi uvicorn sqlalchemy python-dotenv psycopg2-binary scikit-learn pandas joblib nltk torch transformers
```

## Frontend Dependencies

Run this command in the frontend folder:

```bash
npm install
```

## Run Backend

```bash
py -m uvicorn app:app --reload --port 8000
```

## Run Frontend

```bash
npm run dev
```

## Detection Models
1. Regex
2. Decision Tree
3. CNN
4. RoBERTa + MLP