import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import { env } from './config/env';
import { connectDB } from './config/database';
import { logger } from './utils/logger';
import { errorHandler } from './middlewares/error.middleware';
import authRoutes from './routes/auth.routes';

const app = express();

// Security headers
app.use(helmet());

// CORS
app.use(
  cors({
    origin: env.allowedOrigins,
    credentials: true, // allow cookies
  }),
);

// Rate limiting: 20 auth requests per 15 minutes per IP
app.use(
  '/api/auth',
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    message: { success: false, message: 'Too many requests, please try again later' },
    standardHeaders: true,
    legacyHeaders: false,
  }),
);

app.use(express.json());
app.use(cookieParser());

// Health check
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'auth-service', timestamp: new Date().toISOString() });
});

// Routes
app.use('/api/auth', authRoutes);

// Global error handler (must be last)
app.use(errorHandler);

const start = async (): Promise<void> => {
  try {
    await connectDB();

    app.listen(env.port, () => {
      logger.info(`Auth service running on port ${env.port}`);
    });
  } catch (err) {
    logger.error('Failed to start auth service', { error: err });
    process.exit(1);
  }
};

start();
