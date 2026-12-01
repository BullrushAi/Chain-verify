import { Logger, Module, type DynamicModule } from '@nestjs/common';

import { ChainVerifyAdaptersModule } from '../adapters/adapters.module.js';
import { DatabaseModule } from '../database/database.module.js';
import { InvoiceProofModule } from '../invoice-proof/invoice-proof.module.js';
import { VerificationModule } from '../verification/verification.module.js';
import { brokerFlagOn, type BrokerEnv } from './broker-config.js';
import { AptriaBrokerController } from './aptria-broker.controller.js';
import {
  APTRIA_BROKER_CLOCK,
  APTRIA_BROKER_DB,
  APTRIA_BROKER_ENV,
  APTRIA_BROKER_LOG_SINK,
  AptriaBrokerService,
  type BrokerClock,
  type BrokerLogSink,
} from './aptria-broker.service.js';

const brokerLogger = new Logger('AptriaBroker');
const defaultSink: BrokerLogSink = (line) => brokerLogger.log(line);
const defaultClock: BrokerClock = () => Date.now();

/**
 * C3: `register()` only reads APTRIA_BROKER_ENABLED and never throws. Flag not exactly "true": an
 * empty module (no routes, 404). Flag on: the controller is mounted and every configuration or
 * store fault is handled inside AptriaBrokerService.onModuleInit as disabled-mode (503), so the
 * host's /api/usage and /api/verify keep booting and serving.
 */
@Module({})
export class AptriaBrokerModule {
  static register(env: BrokerEnv = process.env): DynamicModule {
    let on = false;
    try {
      on = brokerFlagOn(env);
    } catch {
      on = false;
    }
    if (!on) return { module: AptriaBrokerModule };
    return {
      module: AptriaBrokerModule,
      imports: [DatabaseModule, ChainVerifyAdaptersModule, VerificationModule, InvoiceProofModule],
      controllers: [AptriaBrokerController],
      providers: [
        AptriaBrokerService,
        { provide: APTRIA_BROKER_ENV, useValue: env },
        { provide: APTRIA_BROKER_CLOCK, useValue: defaultClock },
        { provide: APTRIA_BROKER_LOG_SINK, useValue: defaultSink },
        { provide: APTRIA_BROKER_DB, useValue: null },
      ],
      exports: [AptriaBrokerService],
    };
  }
}
