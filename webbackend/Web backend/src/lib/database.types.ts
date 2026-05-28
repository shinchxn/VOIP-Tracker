export type Json =
  | string
  | number
  | boolean
  | null
  | { [key: string]: Json | undefined }
  | Json[]

export interface Database {
  public: {
    Tables: {
      sessions: {
        Row: any // To be detailed later
        Insert: any
        Update: any
      }
      alerts: {
        Row: any
        Insert: any
        Update: any
      }
      fraud_scores: {
        Row: any
        Insert: any
        Update: any
      }
      behavioral_flags: {
        Row: any
        Insert: any
        Update: any
      }
      packets: {
        Row: any
        Insert: any
        Update: any
      }
      port_scan_results: {
        Row: any
        Insert: any
        Update: any
      }
      infrastructure: {
        Row: any
        Insert: any
        Update: any
      }
      osint_results: {
        Row: any
        Insert: any
        Update: any
      }
      sip_analysis: {
        Row: any
        Insert: any
        Update: any
      }
      provider_identification: {
        Row: any
        Insert: any
        Update: any
      }
    }
  }
}
